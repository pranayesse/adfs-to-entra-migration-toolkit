function New-EntraEnterpriseAppConfig {
    <#
    .SYNOPSIS
    Generates an Entra enterprise app configuration (JSON) for each scored relying party.

    .DESCRIPTION
    Output contains the Graph payloads Publish-EntraEnterpriseApp needs: identifier URIs,
    reply URLs, SSO mode, assignment requirement, a claims mapping policy, group claim
    settings, Conditional Access suggestions and a list of manual steps.
    Microsoft platform and disabled trusts are skipped.

    .EXAMPLE
    Get-EntraMigrationReadiness -Path .\adfs-inventory.json | New-EntraEnterpriseAppConfig -OutputPath .\entra-configs
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, ValueFromPipeline)]$Readiness,
        [string]$OutputPath,
        [switch]$ExcludeBlocked
    )
    process {
        foreach ($r in @($Readiness)) {
            if ($r.Status -in 'NotApplicable', 'Disabled') { Write-Verbose "Skipping $($r.Name) ($($r.Status))"; continue }
            if ($ExcludeBlocked -and $r.Status -eq 'Blocked') { Write-Verbose "Skipping blocked $($r.Name)"; continue }
            $config = ConvertTo-EntraAppConfig -Readiness $r
            if ($OutputPath) {
                $file = Join-Path $OutputPath ("{0}.json" -f (Get-SafeFileName $r.Name))
                Save-JsonFile -InputObject $config -Path $file
                Write-Verbose "Wrote $file"
            }
            $config
        }
    }
}
