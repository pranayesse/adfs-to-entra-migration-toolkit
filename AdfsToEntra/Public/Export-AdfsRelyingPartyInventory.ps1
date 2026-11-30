function Export-AdfsRelyingPartyInventory {
    <#
    .SYNOPSIS
    Exports every ADFS relying party trust (and Web API application) with its claim rules to JSON.

    .DESCRIPTION
    Run on the primary ADFS server as a member of the farm admins. Read-only: it calls only
    Get-Adfs* cmdlets. Certificates are exported as public data (subject, thumbprint, expiry,
    public key bytes); no private keys are touched.

    .EXAMPLE
    Export-AdfsRelyingPartyInventory -Path .\adfs-inventory.json
    #>
    [CmdletBinding()]
    param(
        [string]$Path,
        [switch]$ExcludeWebApiApplications
    )

    if (-not (Get-Command Get-AdfsRelyingPartyTrust -ErrorAction SilentlyContinue)) {
        throw 'The ADFS PowerShell module was not found. Run this on an ADFS server (primary node) as a farm administrator.'
    }

    $props = Get-AdfsProperties
    $records = New-Object System.Collections.Generic.List[object]

    foreach ($rp in @(Get-AdfsRelyingPartyTrust)) {
        Write-Verbose "Relying party trust: $($rp.Name)"
        $records.Add((ConvertTo-AdfsInventoryRecord -RelyingParty $rp))
    }
    if (-not $ExcludeWebApiApplications -and (Get-Command Get-AdfsWebApiApplication -ErrorAction SilentlyContinue)) {
        foreach ($api in @(Get-AdfsWebApiApplication)) {
            Write-Verbose "Web API application: $($api.Name)"
            $records.Add((ConvertTo-AdfsInventoryRecord -RelyingParty $api -Kind WebApiApplication))
        }
    }

    $farm = [pscustomobject]@{
        hostName             = "$($props.HostName)"
        identifier           = "$($props.Identifier)"
        computerName         = $env:COMPUTERNAME
        farmBehaviorLevel    = "$($props.CurrentFarmBehavior)"
    }
    $inventory = New-AdfsInventory -Farm $farm -RelyingParties $records

    if ($Path) {
        Save-JsonFile -InputObject $inventory -Path $Path
        Write-Verbose "Inventory written to $Path"
    }
    $inventory
}
