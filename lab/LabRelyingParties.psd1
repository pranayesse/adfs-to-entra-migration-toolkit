# Relying parties used by the tests, the sample inventory and the lab seeding script.
# Property names match Get-AdfsRelyingPartyTrust output.
@{
    Farm           = @{ HostName = 'adfs.contoso.com'; Identifier = 'http://adfs.contoso.com/adfs/services/trust' }
    RelyingParties = @(
        @{
            Name                    = 'HR Portal'
            Identifier              = @('https://hr.contoso.com/saml')
            SamlEndpoints           = @(
                @{ Binding = 'POST'; Protocol = 'SAMLAssertionConsumer'; Location = 'https://hr.contoso.com/saml/acs'; Index = 0; IsDefault = $true },
                @{ Binding = 'Redirect'; Protocol = 'SAMLLogout'; Location = 'https://hr.contoso.com/saml/logout'; Index = 0; IsDefault = $false }
            )
            AccessControlPolicyName = 'Permit everyone'
            SignatureAlgorithm      = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256'
            IssuanceTransformRules  = @'
@RuleTemplate = "LdapClaims"
@RuleName = "Send LDAP attributes"
c:[Type == "http://schemas.microsoft.com/ws/2008/06/identity/claims/windowsaccountname", Issuer == "AD AUTHORITY"]
 => issue(store = "Active Directory", types = ("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress", "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname", "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname", "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name"), query = ";mail,givenName,sn,displayName;{0}", param = c.Value);

@RuleTemplate = "MapClaims"
@RuleName = "Email as NameID"
c:[Type == "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"]
 => issue(Type = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier", Issuer = c.Issuer, OriginalIssuer = c.OriginalIssuer, Value = c.Value, ValueType = c.ValueType, Properties["http://schemas.xmlsoap.org/ws/2005/05/identity/claimproperties/format"] = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress");
'@
        },
        @{
            Name                          = 'Expense Reporting'
            Identifier                    = @('urn:contoso:expenses')
            WSFedEndpoint                 = 'https://expenses.contoso.com/signin-wsfed'
            AccessControlPolicyName       = 'Permit specific group'
            AccessControlPolicyParameters = @{ GroupParameter = @('CONTOSO\Expense-Users') }
            SignatureAlgorithm            = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256'
            IssuanceTransformRules        = @'
@RuleTemplate = "LdapClaims"
@RuleName = "UPN and groups"
c:[Type == "http://schemas.microsoft.com/ws/2008/06/identity/claims/windowsaccountname", Issuer == "AD AUTHORITY"]
 => issue(store = "Active Directory", types = ("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn", "http://schemas.microsoft.com/ws/2008/06/identity/claims/role"), query = ";userPrincipalName,tokenGroups(SAMAccountName);{0}", param = c.Value);
'@
        },
        @{
            Name                    = 'Legacy Payroll'
            Identifier              = @('https://payroll.contoso.local/sso')
            SamlEndpoints           = @(
                @{ Binding = 'POST'; Protocol = 'SAMLAssertionConsumer'; Location = 'http://payroll.contoso.local/sso/acs'; Index = 0; IsDefault = $true },
                @{ Binding = 'Artifact'; Protocol = 'SAMLAssertionConsumer'; Location = 'https://payroll.contoso.local/sso/artifact'; Index = 1; IsDefault = $false }
            )
            AccessControlPolicyName = 'Permit everyone'
            SignatureAlgorithm      = 'http://www.w3.org/2000/09/xmldsig#rsa-sha1'
            LabAttributeStore       = 'PayrollSQL'
            IssuanceTransformRules  = @'
@RuleTemplate = "LdapClaims"
@RuleName = "UPN"
c:[Type == "http://schemas.microsoft.com/ws/2008/06/identity/claims/windowsaccountname", Issuer == "AD AUTHORITY"]
 => issue(store = "Active Directory", types = ("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn"), query = ";userPrincipalName;{0}", param = c.Value);

@RuleName = "Payroll ID from SQL"
c:[Type == "http://schemas.microsoft.com/ws/2008/06/identity/claims/windowsaccountname"]
 => issue(store = "PayrollSQL", types = ("http://payroll.contoso.com/claims/employeenumber"), query = "SELECT EmployeeNumber FROM dbo.Staff WHERE Login = {0}; -- lookup", param = c.Value);
'@
        },
        @{
            Name                    = 'Engineering Wiki'
            Identifier              = @('https://wiki.contoso.com/')
            SamlEndpoints           = @(
                @{ Binding = 'POST'; Protocol = 'SAMLAssertionConsumer'; Location = 'https://wiki.contoso.com/saml/SSO'; Index = 0; IsDefault = $true }
            )
            AccessControlPolicyName = 'Permit everyone and require MFA'
            SignatureAlgorithm      = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256'
            EncryptClaims           = $true
            EncryptionCertificate   = @{ Subject = 'CN=wiki.contoso.com'; Thumbprint = '3F2A9C1D7E5B4A6F8C0D2E1B9A7C5D3E1F0A2B4C'; NotAfter = '2027-06-30T00:00:00Z' }
            IssuanceTransformRules  = @'
@RuleTemplate = "PassThroughClaims"
@RuleName = "Pass through UPN"
c:[Type == "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn"]
 => issue(claim = c);

@RuleTemplate = "PassThroughClaims"
@RuleName = "Pass through name"
c:[Type == "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name"]
 => issue(claim = c);
'@
        },
        @{
            Name                          = 'Partner Portal'
            Identifier                    = @('https://partners.contoso.com/')
            SamlEndpoints                 = @(
                @{ Binding = 'POST'; Protocol = 'SAMLAssertionConsumer'; Location = 'https://partners.contoso.com/auth/saml'; Index = 0; IsDefault = $true }
            )
            SignatureAlgorithm            = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256'
            IssuanceTransformRules        = @'
@RuleName = "Strip domain from account name"
c:[Type == "http://schemas.microsoft.com/ws/2008/06/identity/claims/windowsaccountname"]
 => issue(Type = "http://partner.contoso.com/claims/username", Value = RegExReplace(c.Value, "(?i)^CONTOSO\\", ""));

@RuleTemplate = "EmitGroupClaims"
@RuleName = "Partner admins role"
c:[Type == "http://schemas.microsoft.com/ws/2008/06/identity/claims/groupsid", Value == "S-1-5-21-1004336348-1177238915-682003330-1105", Issuer == "AD AUTHORITY"]
 => issue(Type = "http://schemas.microsoft.com/ws/2008/06/identity/claims/role", Value = "PartnerAdmin", Issuer = c.Issuer, OriginalIssuer = c.OriginalIssuer, ValueType = c.ValueType);

@RuleName = "Flag users without email"
NOT EXISTS([Type == "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"])
 => issue(Type = "http://partner.contoso.com/claims/noemail", Value = "true");
'@
            IssuanceAuthorizationRules    = @'
@RuleTemplate = "Authorization"
@RuleName = "Permit partner users group"
c:[Type == "http://schemas.microsoft.com/ws/2008/06/identity/claims/groupsid", Value == "S-1-5-21-1004336348-1177238915-682003330-1110", Issuer == "AD AUTHORITY"]
 => issue(Type = "http://schemas.microsoft.com/authorization/claims/permit", Value = "PermitUsersWithClaim");

@RuleName = "Deny via proxy"
c:[Type == "http://schemas.microsoft.com/2012/01/requestcontext/claims/x-ms-proxy"]
 => issue(Type = "http://schemas.microsoft.com/authorization/claims/deny", Value = "DenyUsersWithClaim");
'@
            AdditionalAuthenticationRules = @'
c:[Type == "http://schemas.microsoft.com/ws/2012/01/insidecorporatenetwork", Value == "false"]
 => issue(Type = "http://schemas.microsoft.com/ws/2008/06/identity/claims/authenticationmethod", Value = "http://schemas.microsoft.com/claims/multipleauthn");
'@
        },
        @{
            Name                    = 'Sales Dashboard'
            Identifier              = @('https://sales.contoso.com/sp')
            SamlEndpoints           = @(
                @{ Binding = 'POST'; Protocol = 'SAMLAssertionConsumer'; Location = 'https://sales.contoso.com/sp/acs'; Index = 0; IsDefault = $true }
            )
            AccessControlPolicyName = 'Permit everyone and require MFA from extranet access'
            SignatureAlgorithm      = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256'
            IssuanceTransformRules  = @'
@RuleTemplate = "LdapClaims"
@RuleName = "Sales attributes"
c:[Type == "http://schemas.microsoft.com/ws/2008/06/identity/claims/windowsaccountname", Issuer == "AD AUTHORITY"]
 => issue(store = "Active Directory", types = ("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn", "http://sales.contoso.com/claims/region", "http://sales.contoso.com/claims/employeenumber", "http://sales.contoso.com/claims/department"), query = ";userPrincipalName,extensionAttribute3,employeeNumber,department;{0}", param = c.Value);

@RuleName = "Tenant constant"
 => issue(Type = "http://sales.contoso.com/claims/tenant", Value = "contoso-emea");
'@
        },
        @{
            Name                    = 'Old Timesheet'
            Identifier              = @('https://timesheet.contoso.com/')
            Enabled                 = $false
            SamlEndpoints           = @(
                @{ Binding = 'POST'; Protocol = 'SAMLAssertionConsumer'; Location = 'https://timesheet.contoso.com/acs'; Index = 0; IsDefault = $true }
            )
            AccessControlPolicyName = 'Permit everyone'
            IssuanceTransformRules  = @'
@RuleTemplate = "PassThroughClaims"
@RuleName = "Pass through UPN"
c:[Type == "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn"]
 => issue(claim = c);
'@
        },
        @{
            Name                    = 'Device Registration Service'
            Identifier              = @('urn:ms-drs:adfs.contoso.com')
            BuiltIn                 = $true
            AccessControlPolicyName = 'Permit everyone'
            IssuanceTransformRules  = ''
        },
        @{
            Name                       = 'Microsoft Office 365 Identity Platform'
            Identifier                 = @('urn:federation:MicrosoftOnline')
            BuiltIn                    = $true
            IssuanceAuthorizationRules = '=> issue(Type = "http://schemas.microsoft.com/authorization/claims/permit", Value = "true");'
            IssuanceTransformRules     = @'
@RuleName = "Issue UPN"
c:[Type == "http://schemas.microsoft.com/ws/2008/06/identity/claims/windowsaccountname"]
 => issue(store = "Active Directory", types = ("http://schemas.xmlsoap.org/claims/UPN"), query = "samAccountName={0};userPrincipalName;{1}", param = regexreplace(c.Value, "(?<domain>[^\\]+)\\(?<user>.+)", "${user}"), param = c.Value);
'@
        }
    )
}
