BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\AdfsToEntra\AdfsToEntra.psd1') -Force
}

Describe 'ConvertFrom-AdfsClaimRuleSet' {
    It 'returns nothing for an empty rule set' {
        @(ConvertFrom-AdfsClaimRuleSet -RuleSet '').Count | Should -Be 0
    }

    It 'splits rules and keeps semicolons inside strings' {
        $rules = @'
@RuleName = "A"
c:[Type == "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn"] => issue(claim = c);
@RuleName = "B"
c:[Type == "x"] => issue(store = "SQL", types = ("t"), query = "SELECT a FROM b; -- c", param = c.Value);
'@
        $parsed = @(ConvertFrom-AdfsClaimRuleSet -RuleSet $rules)
        $parsed.Count | Should -Be 2
        $parsed[0].Name | Should -Be 'A'
        $parsed[1].Name | Should -Be 'B'
        $parsed[1].Kind | Should -Be 'CustomAttributeStore'
        $parsed[1].EntraSupport | Should -Be 'Unsupported'
    }

    It 'maps LDAP attributes to Entra user attributes' {
        $rule = 'c:[Type == "http://schemas.microsoft.com/ws/2008/06/identity/claims/windowsaccountname", Issuer == "AD AUTHORITY"] => issue(store = "Active Directory", types = ("e", "g", "s"), query = ";mail,givenName,sn;{0}", param = c.Value);'
        $r = ConvertFrom-AdfsClaimRuleSet -RuleSet $rule
        $r.Kind | Should -Be 'LdapAttributes'
        $r.EntraSupport | Should -Be 'Supported'
        $r.EmittedClaims.EntraAttribute | Should -Be @('mail', 'givenname', 'surname')
    }

    It 'flags unmapped LDAP attributes as SupportedWithChanges' {
        $rule = 'c:[Type == "w"] => issue(store = "Active Directory", types = ("x"), query = ";employeeNumber;{0}", param = c.Value);'
        (ConvertFrom-AdfsClaimRuleSet -RuleSet $rule).EntraSupport | Should -Be 'SupportedWithChanges'
    }

    It 'treats tokenGroups as a group claim with the right format' {
        $rule = 'c:[Type == "w"] => issue(store = "Active Directory", types = ("http://schemas.microsoft.com/ws/2008/06/identity/claims/role"), query = ";tokenGroups(SAMAccountName);{0}", param = c.Value);'
        $c = (ConvertFrom-AdfsClaimRuleSet -RuleSet $rule).EmittedClaims[0]
        $c.Source | Should -Be 'groups'
        $c.GroupFormat | Should -Be 'sam_account_name'
    }

    It 'rejects custom LDAP filters' {
        $rule = 'c:[Type == "w"] => issue(store = "Active Directory", types = ("x"), query = "samAccountName={0};mail;{1}", param = c.Value, param = c.Value);'
        (ConvertFrom-AdfsClaimRuleSet -RuleSet $rule).EntraSupport | Should -Be 'Unsupported'
    }

    It 'resolves a transform through a claim produced by an earlier rule' {
        $rules = @'
c:[Type == "w"] => issue(store = "Active Directory", types = ("urn:x:mail"), query = ";mail;{0}", param = c.Value);
c:[Type == "urn:x:mail"] => issue(Type = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier", Value = c.Value, Properties["http://schemas.xmlsoap.org/ws/2005/05/identity/claims/claimproperties/format"] = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress");
'@
        $r = @(ConvertFrom-AdfsClaimRuleSet -RuleSet $rules)[1]
        $r.Kind | Should -Be 'Transform'
        $r.EmittedClaims[0].EntraAttribute | Should -Be 'mail'
        $r.EmittedClaims[0].NameIdFormat | Should -Be 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress'
    }

    It 'does not emit add() claims but lets later rules use them' {
        $rules = @'
c:[Type == "w"] => add(store = "Active Directory", types = ("urn:tmp:upn"), query = ";userPrincipalName;{0}", param = c.Value);
c:[Type == "urn:tmp:upn"] => issue(Type = "urn:app:user", Value = c.Value);
'@
        $parsed = @(ConvertFrom-AdfsClaimRuleSet -RuleSet $rules)
        $parsed[0].EmittedClaims.Count | Should -Be 0
        $parsed[1].EmittedClaims[0].EntraAttribute | Should -Be 'userprincipalname'
    }

    It 'classifies pass-through, static, regex and complex rules' {
        (ConvertFrom-AdfsClaimRuleSet -RuleSet 'c:[Type == "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn"] => issue(claim = c);').Kind | Should -Be 'PassThrough'
        (ConvertFrom-AdfsClaimRuleSet -RuleSet '=> issue(Type = "urn:t", Value = "v");').Kind | Should -Be 'StaticValue'
        $regex = ConvertFrom-AdfsClaimRuleSet -RuleSet 'c:[Type == "http://schemas.microsoft.com/ws/2008/06/identity/claims/windowsaccountname"] => issue(Type = "urn:u", Value = RegExReplace(c.Value, "^D\\", ""));'
        $regex.Kind | Should -Be 'Regex'
        $regex.EmittedClaims[0].Source | Should -Be 'manual'
        $complex = ConvertFrom-AdfsClaimRuleSet -RuleSet 'NOT EXISTS([Type == "urn:a"]) => issue(Type = "urn:b", Value = "1");'
        $complex.Kind | Should -Be 'Complex'
        $complex.EntraSupport | Should -Be 'Unsupported'
    }

    It 'never emits a group-conditional constant unconditionally' {
        $rule = 'c:[Type == "http://schemas.microsoft.com/ws/2008/06/identity/claims/groupsid", Value == "S-1-5-21-1"] => issue(Type = "urn:role", Value = "Admin");'
        $r = ConvertFrom-AdfsClaimRuleSet -RuleSet $rule
        $r.Kind | Should -Be 'GroupToClaim'
        $r.EmittedClaims[0].Source | Should -Be 'manual'
    }

    It 'classifies authorization rules' {
        (ConvertFrom-AdfsClaimRuleSet -RuleSet '=> issue(Type = "http://schemas.microsoft.com/authorization/claims/permit", Value = "true");').Kind | Should -Be 'PermitAll'
        $g = ConvertFrom-AdfsClaimRuleSet -RuleSet 'c:[Type == "http://schemas.microsoft.com/ws/2008/06/identity/claims/groupsid", Value == "S-1-5-21-9"] => issue(Type = "http://schemas.microsoft.com/authorization/claims/permit", Value = "PermitUsersWithClaim");'
        $g.Kind | Should -Be 'PermitByGroup'
        $g.GroupValues | Should -Be @('S-1-5-21-9')
    }
}
