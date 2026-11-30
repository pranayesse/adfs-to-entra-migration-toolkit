<#
.SYNOPSIS
Returns the lab relying parties from LabRelyingParties.psd1 as objects shaped like
Get-AdfsRelyingPartyTrust output. Used by the tests and by Build-SampleInventory.ps1.
#>
[CmdletBinding()]
param([string]$DefinitionPath = (Join-Path $PSScriptRoot 'LabRelyingParties.psd1'))

$data = Import-PowerShellDataFile -Path $DefinitionPath
foreach ($def in $data.RelyingParties) {
    $endpoints = @(foreach ($e in @($def.SamlEndpoints)) { if ($e) { [pscustomobject]$e } })
    $cert = $null
    if ($def.EncryptionCertificate) { $cert = [pscustomobject]$def.EncryptionCertificate }
    [pscustomobject]@{
        Name                          = $def.Name
        Identifier                    = @($def.Identifier)
        Enabled                       = $(if ($def.ContainsKey('Enabled')) { $def.Enabled } else { $true })
        WSFedEndpoint                 = $def.WSFedEndpoint
        SamlEndpoints                 = $endpoints
        IssuanceTransformRules        = $def.IssuanceTransformRules
        IssuanceAuthorizationRules    = $def.IssuanceAuthorizationRules
        AdditionalAuthenticationRules = $def.AdditionalAuthenticationRules
        AccessControlPolicyName       = $def.AccessControlPolicyName
        AccessControlPolicyParameters = $def.AccessControlPolicyParameters
        ClaimsProviderName            = @('Active Directory')
        SignatureAlgorithm            = $def.SignatureAlgorithm
        EncryptClaims                 = [bool]$def.EncryptClaims
        EncryptionCertificate         = $cert
        RequestSigningCertificate     = @()
        TokenLifetime                 = 0
        MetadataUrl                   = $null
        SamlResponseSignature         = 'AssertionOnly'
        Notes                         = $null
    }
}
