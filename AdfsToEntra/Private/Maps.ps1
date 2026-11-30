# Lookup tables shared by the parser, the scorer and the config generator.

# Entra non-gallery SAML application template (same id in every tenant).
$script:NonGalleryTemplateId = '8adf8e6e-67b2-4cf2-a259-e3dc5476c621'

$script:PermitClaimType = 'http://schemas.microsoft.com/authorization/claims/permit'
$script:DenyClaimType = 'http://schemas.microsoft.com/authorization/claims/deny'
$script:AuthMethodClaimType = 'http://schemas.microsoft.com/ws/2008/06/identity/claims/authenticationmethod'
$script:NameIdClaimType = 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier'
$script:EntraGroupsClaimType = 'http://schemas.microsoft.com/ws/2008/06/identity/claims/groups'

# Incoming claim types that carry group membership.
$script:GroupClaimTypes = @(
    'http://schemas.microsoft.com/ws/2008/06/identity/claims/groupsid',
    'http://schemas.xmlsoap.org/claims/Group'
)

# AD LDAP attribute (lower case) -> Entra user attribute (claims mapping policy "ID").
$script:LdapToEntra = @{
    'mail'                     = 'mail'
    'userprincipalname'        = 'userprincipalname'
    'displayname'              = 'displayname'
    'cn'                       = 'displayname'
    'givenname'                = 'givenname'
    'sn'                       = 'surname'
    'samaccountname'           = 'onpremisessamaccountname'
    'employeeid'               = 'employeeid'
    'department'               = 'department'
    'title'                    = 'jobtitle'
    'company'                  = 'companyname'
    'telephonenumber'          = 'telephonenumber'
    'mobile'                   = 'mobilephone'
    'facsimiletelephonenumber' = 'facsimiletelephonenumber'
    'streetaddress'            = 'streetaddress'
    'l'                        = 'city'
    'st'                       = 'state'
    'postalcode'               = 'postalcode'
    'c'                        = 'country'
    'co'                       = 'country'
    'mailnickname'             = 'mailnickname'
    'preferredlanguage'        = 'preferredlanguage'
    'objectsid'                = 'onpremisessecurityidentifier'
    'objectguid'               = 'onpremisesimmutableid'
    'othermailbox'             = 'othermail'
}
foreach ($n in 1..15) { $script:LdapToEntra["extensionattribute$n"] = "extensionattribute$n" }

# Well-known ADFS claim types -> Entra source. "GROUPS:<format>" means a group claim.
$script:ClaimTypeToEntra = @{
    'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn'                  = 'userprincipalname'
    'http://schemas.xmlsoap.org/claims/UPN'                                      = 'userprincipalname'
    'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress'         = 'mail'
    'http://schemas.xmlsoap.org/claims/EmailAddress'                             = 'mail'
    'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname'            = 'givenname'
    'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname'              = 'surname'
    'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name'                 = 'displayname'
    'http://schemas.xmlsoap.org/claims/CommonName'                               = 'displayname'
    'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier'       = 'userprincipalname'
    'http://schemas.microsoft.com/ws/2008/06/identity/claims/windowsaccountname' = 'onpremisessamaccountname'
    'http://schemas.microsoft.com/ws/2008/06/identity/claims/primarysid'         = 'onpremisessecurityidentifier'
    'http://schemas.microsoft.com/ws/2008/06/identity/claims/role'               = 'assignedroles'
    'http://schemas.microsoft.com/ws/2008/06/identity/claims/groupsid'           = 'GROUPS:sid'
    'http://schemas.xmlsoap.org/claims/Group'                                    = 'GROUPS:sam_account_name'
}

# Identifiers of relying parties that belong to Microsoft's own platform and move with the
# domain federation cutover, not as enterprise apps.
$script:PlatformIdentifierPatterns = @(
    '^urn:federation:MicrosoftOnline',
    '^urn:ms-drs:',
    '^https?://enterpriseregistration\.'
)
