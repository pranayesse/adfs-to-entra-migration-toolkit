@{
    RootModule        = 'AdfsToEntra.psm1'
    ModuleVersion     = '0.1.0'
    GUID              = '5f0c3a6e-8a41-4d7b-9a43-2d6b1c7e9f10'
    Author            = 'Pranay Mokida'
    CompanyName       = 'Community'
    Copyright         = '(c) 2026 Pranay Mokida. MIT License.'
    Description       = 'Exports ADFS relying party trusts and claim rules, scores readiness for Microsoft Entra ID, and generates Entra enterprise app configurations.'
    PowerShellVersion = '5.1'
    FunctionsToExport = @(
        'Export-AdfsRelyingPartyInventory',
        'Import-AdfsRelyingPartyInventory',
        'ConvertFrom-AdfsClaimRuleSet',
        'Get-EntraMigrationReadiness',
        'New-EntraEnterpriseAppConfig',
        'Invoke-AdfsToEntraAssessment',
        'Publish-EntraEnterpriseApp'
    )
    CmdletsToExport   = @()
    VariablesToExport = @()
    AliasesToExport   = @()
    PrivateData       = @{
        PSData = @{
            Tags       = @('ADFS', 'EntraID', 'AzureAD', 'Migration', 'SAML', 'Identity')
            LicenseUri = 'https://opensource.org/licenses/MIT'
        }
    }
}
