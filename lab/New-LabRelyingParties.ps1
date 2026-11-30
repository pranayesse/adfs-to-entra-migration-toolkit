<#
.SYNOPSIS
Seeds a LAB ADFS farm with the test relying parties from LabRelyingParties.psd1.

.DESCRIPTION
Creates each relying party with a name prefix (default "LAB - ") so they are easy to find and
remove, and identifiers get a ":lab" / "?lab=1" suffix so they cannot clash with real trusts.
Microsoft built-in trusts in the definitions are skipped.

ADFS refuses a rule that names an attribute store it does not have ("Legacy Payroll" uses a
SQL store). -CreateMissingStores registers a dummy SQL store with that name. Some ADFS
versions also reject http:// SAML endpoints; a trust ADFS refuses is reported and skipped.

Do not run this against production. Use -WhatIf first.

.EXAMPLE
.\New-LabRelyingParties.ps1 -WhatIf
.\New-LabRelyingParties.ps1 -CreateMissingStores
.\New-LabRelyingParties.ps1 -Remove
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$Prefix = 'LAB - ',
    [switch]$CreateMissingStores,
    [switch]$Remove
)

if (-not (Get-Command Add-AdfsRelyingPartyTrust -ErrorAction SilentlyContinue)) {
    throw 'Run this on a lab ADFS server (ADFS PowerShell module not found).'
}

$data = Import-PowerShellDataFile -Path (Join-Path $PSScriptRoot 'LabRelyingParties.psd1')

foreach ($def in $data.RelyingParties) {
    if ($def.BuiltIn) { continue }
    $name = "$Prefix$($def.Name)"
    $existing = Get-AdfsRelyingPartyTrust -Name $name -ErrorAction SilentlyContinue

    if ($Remove) {
        if ($existing -and $PSCmdlet.ShouldProcess($name, 'Remove relying party trust')) {
            Remove-AdfsRelyingPartyTrust -TargetName $name
        }
        continue
    }
    if ($existing) { Write-Warning "$name already exists; skipping."; continue }

    if ($def.LabAttributeStore -and -not (Get-AdfsAttributeStore -Name $def.LabAttributeStore -ErrorAction SilentlyContinue)) {
        if ($CreateMissingStores -and $PSCmdlet.ShouldProcess($def.LabAttributeStore, 'Add dummy SQL attribute store')) {
            Add-AdfsAttributeStore -Name $def.LabAttributeStore -StoreType SQL -Configuration @{ name = 'Connection'; value = 'Server=localhost;Database=LabPayroll;Integrated Security=True' }
        }
        elseif (-not $CreateMissingStores) {
            Write-Warning "$name uses attribute store '$($def.LabAttributeStore)', which does not exist. Re-run with -CreateMissingStores, or it will fail."
        }
    }

    # Lab identifiers get the prefix as a query string so they never collide with real apps.
    $params = @{
        Name                   = $name
        Identifier             = @($def.Identifier | ForEach-Object { if ($_ -match '^https?://') { "$_" + '?lab=1' } else { "$_" + ':lab' } })
        IssuanceTransformRules = $def.IssuanceTransformRules
        Enabled                = $(if ($def.ContainsKey('Enabled')) { $def.Enabled } else { $true })
    }
    if ($def.WSFedEndpoint) { $params.WSFedEndpoint = $def.WSFedEndpoint }
    if ($def.SignatureAlgorithm) { $params.SignatureAlgorithm = $def.SignatureAlgorithm }
    if ($def.SamlEndpoints) {
        $params.SamlEndpoint = @(foreach ($e in $def.SamlEndpoints) {
                New-AdfsSamlEndpoint -Binding $e.Binding -Protocol $e.Protocol -Uri $e.Location -Index $e.Index -IsDefault $e.IsDefault
            })
    }
    if ($def.AccessControlPolicyName) {
        $params.AccessControlPolicyName = $def.AccessControlPolicyName
        if ($def.AccessControlPolicyParameters) {
            Write-Warning "$name uses '$($def.AccessControlPolicyName)'. Check that group '$($def.AccessControlPolicyParameters.GroupParameter -join ', ')' exists in your lab AD."
            $params.AccessControlPolicyParameters = $def.AccessControlPolicyParameters
        }
    }
    elseif ($def.IssuanceAuthorizationRules) {
        $params.IssuanceAuthorizationRules = $def.IssuanceAuthorizationRules
    }
    if ($def.AdditionalAuthenticationRules) { $params.AdditionalAuthenticationRules = $def.AdditionalAuthenticationRules }

    if ($PSCmdlet.ShouldProcess($name, 'Add relying party trust')) {
        try {
            Add-AdfsRelyingPartyTrust @params -ErrorAction Stop
            Write-Host "Created $name"
        }
        catch {
            Write-Warning "ADFS refused '$name': $($_.Exception.Message)"
        }
    }
}
