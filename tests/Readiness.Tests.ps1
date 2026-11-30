BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\AdfsToEntra\AdfsToEntra.psd1') -Force
    $lab = @(& (Join-Path $PSScriptRoot '..\lab\Get-LabRelyingParty.ps1'))
    $inventory = & (Get-Module AdfsToEntra) {
        param($lab)
        New-AdfsInventory -Farm $null -RelyingParties @($lab | ForEach-Object { ConvertTo-AdfsInventoryRecord -RelyingParty $_ })
    } $lab
    # Round-trip through JSON so the tests see what a real export file looks like.
    $inventory = ConvertTo-Json -InputObject $inventory -Depth 15 | ConvertFrom-Json
    $script:results = @{}
    foreach ($r in Get-EntraMigrationReadiness -Inventory $inventory) { $script:results[$r.Name] = $r }
}

Describe 'Get-EntraMigrationReadiness' {
    It 'scores every lab relying party' {
        $script:results.Count | Should -Be 9
    }

    It 'marks a clean LDAP + NameID SAML app Ready' {
        $r = $script:results['HR Portal']
        $r.Status | Should -Be 'Ready'
        $r.Score | Should -Be 100
        $r.NameIdFormat | Should -Be 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress'
        $r.LogoutUrl | Should -Be 'https://hr.contoso.com/saml/logout'
    }

    It 'blocks SQL attribute stores, artifact binding and http reply URLs' {
        $r = $script:results['Legacy Payroll']
        $r.Status | Should -Be 'Blocked'
        ($r.Blockers -join "`n") | Should -Match 'PayrollSQL'
        ($r.Blockers -join "`n") | Should -Match 'artifact'
        ($r.Blockers -join "`n") | Should -Match 'HTTPS'
        $r.ReplyUrls | Should -Not -Contain 'https://payroll.contoso.local/sso/artifact'
    }

    It 'maps "Permit specific group" to required assignment' {
        $r = $script:results['Expense Reporting']
        $r.Authorization.AppRoleAssignmentRequired | Should -BeTrue
        $r.Authorization.GroupsToAssign | Should -Contain 'CONTOSO\Expense-Users'
        $r.Protocol | Should -Be 'WS-Fed'
    }

    It 'turns MFA access policies into Conditional Access hints' {
        $script:results['Engineering Wiki'].Authorization.ConditionalAccess[0] | Should -Match 'MFA'
        $script:results['Sales Dashboard'].Authorization.ConditionalAccess[0] | Should -Match 'named locations'
    }

    It 'reads legacy authorization and additional authentication rules' {
        $r = $script:results['Partner Portal']
        $r.Authorization.AppRoleAssignmentRequired | Should -BeTrue
        $r.Authorization.GroupsToAssign | Should -Contain 'S-1-5-21-1004336348-1177238915-682003330-1110'
        $r.Authorization.ConditionalAccess.Count | Should -Be 2
        $r.Status | Should -Be 'Blocked'
    }

    It 'separates disabled and Microsoft platform trusts' {
        $script:results['Old Timesheet'].Status | Should -Be 'Disabled'
        $script:results['Device Registration Service'].Status | Should -Be 'NotApplicable'
        $script:results['Microsoft Office 365 Identity Platform'].Status | Should -Be 'NotApplicable'
    }
}

Describe 'New-EntraEnterpriseAppConfig' {
    BeforeAll {
        $script:configs = @{}
        foreach ($c in ($script:results.Values | New-EntraEnterpriseAppConfig)) { $script:configs[$c.displayName] = $c }
    }

    It 'skips disabled and platform trusts' {
        $script:configs.Keys | Should -Not -Contain 'Old Timesheet'
        $script:configs.Keys | Should -Not -Contain 'Device Registration Service'
        $script:configs.Count | Should -Be 6
    }

    It 'builds identifiers, reply URLs and a claims mapping policy' {
        $c = $script:configs['HR Portal']
        $c.application.identifierUris | Should -Be @('https://hr.contoso.com/saml')
        $c.application.web.redirectUris | Should -Be @('https://hr.contoso.com/saml/acs')
        $c.servicePrincipal.preferredSingleSignOnMode | Should -Be 'saml'
        $def = $c.claimsMappingPolicy.definition[0] | ConvertFrom-Json
        $def.ClaimsMappingPolicy.ClaimsSchema.ID | Should -Contain 'mail'
        $nameId = $def.ClaimsMappingPolicy.ClaimsSchema | Where-Object SamlClaimType -like '*nameidentifier'
        $nameId.SamlNameIdFormat | Should -Be 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress'
    }

    It 'configures group claims and assignment' {
        $c = $script:configs['Expense Reporting']
        $c.application.groupMembershipClaims | Should -Be 'SecurityGroup'
        $c.application.optionalClaims.saml2Token[0].additionalProperties | Should -Contain 'sam_account_name'
        $c.application.optionalClaims.saml2Token[0].additionalProperties | Should -Contain 'emit_as_roles'
        $c.servicePrincipal.appRoleAssignmentRequired | Should -BeTrue
    }

    It 'emits constants and lists unmapped attributes as manual steps' {
        $c = $script:configs['Sales Dashboard']
        ($c.claimsMappingPolicy.claimsSchema | Where-Object Value -eq 'contoso-emea') | Should -Not -BeNullOrEmpty
        ($c.manualSteps -join "`n") | Should -Match 'employeenumber'
    }

    It 'keeps conditional claims out of the policy' {
        $c = $script:configs['Partner Portal']
        $c.claimsMappingPolicy | Should -BeNullOrEmpty
        ($c.manualSteps -join "`n") | Should -Match 'PartnerAdmin'
    }

    It 'carries the token encryption certificate' {
        $c = $script:configs['Engineering Wiki']
        $c.saml.tokenEncryption.enabled | Should -BeTrue
        $c.saml.tokenEncryption.certificate.subject | Should -Be 'CN=wiki.contoso.com'
    }
}

Describe 'Invoke-AdfsToEntraAssessment' {
    It 'writes the report files from the sample inventory' {
        $out = Join-Path $TestDrive 'out'
        $summary = Invoke-AdfsToEntraAssessment -InventoryPath (Join-Path $PSScriptRoot '..\samples\sample-inventory.json') -OutputPath $out
        $summary.RelyingParties | Should -Be 9
        $summary.Ready | Should -Be 4
        $summary.Blocked | Should -Be 2
        Join-Path $out 'report.html' | Should -Exist
        Join-Path $out 'readiness.csv' | Should -Exist
        @(Get-ChildItem (Join-Path $out 'entra-configs') -Filter *.json).Count | Should -Be 6
    }
}
