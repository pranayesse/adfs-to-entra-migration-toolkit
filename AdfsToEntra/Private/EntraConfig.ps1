# Builds the Entra enterprise app configuration for one readiness result.

function ConvertTo-EntraAppConfig {
    param([Parameter(Mandatory)]$Readiness)
    $r = $Readiness
    $manual = New-Object System.Collections.Generic.List[string]
    $schema = New-Object System.Collections.Generic.List[object]
    $seen = @{}
    $groupClaim = $null

    foreach ($c in @($r.EmittedClaims)) {
        if ($seen.ContainsKey($c.ClaimType)) { continue }
        $seen[$c.ClaimType] = $true
        $isNameId = $c.ClaimType -eq $script:NameIdClaimType
        switch ($c.Source) {
            'user' {
                $entry = [ordered]@{ Source = 'user'; ID = $c.EntraAttribute; SamlClaimType = $c.ClaimType }
                if ($isNameId -and $c.NameIdFormat) { $entry['SamlNameIdFormat'] = $c.NameIdFormat }
                $schema.Add([pscustomobject]$entry)
            }
            'constant' {
                $schema.Add([pscustomobject][ordered]@{ Value = $c.Value; SamlClaimType = $c.ClaimType })
            }
            'groups' {
                if (-not $groupClaim) { $groupClaim = $c }
                else { $manual.Add("More than one group claim ($($groupClaim.ClaimType), $($c.ClaimType)); Entra emits a single groups claim.") }
            }
            'manual' {
                $from = ''
                if ($c.EntraAttribute) { $from = " (from user.$($c.EntraAttribute))" }
                $manual.Add("Claim '$($c.ClaimType)'$from not emitted automatically: $($c.ManualReason).")
            }
            default {
                $manual.Add("Claim '$($c.ClaimType)' has no Entra source; add it by hand (directory extension or claims transformation).")
            }
        }
    }

    $optionalClaims = $null
    $groupMembershipClaims = $null
    if ($groupClaim) {
        $groupMembershipClaims = 'SecurityGroup'
        $props = New-Object System.Collections.Generic.List[string]
        switch ($groupClaim.GroupFormat) {
            'sid' { }
            'distinguished_name' { $props.Add('sam_account_name'); $manual.Add('ADFS sent group DNs; Entra will send sAMAccountName instead. Check the app.') }
            default { if ($groupClaim.GroupFormat) { $props.Add($groupClaim.GroupFormat) } }
        }
        if ($groupClaim.ClaimType -eq 'http://schemas.microsoft.com/ws/2008/06/identity/claims/role') { $props.Add('emit_as_roles') }
        elseif ($groupClaim.ClaimType -ne $script:EntraGroupsClaimType) {
            $manual.Add("ADFS sent groups as '$($groupClaim.ClaimType)'. In the portal, customise the group claim name to match.")
        }
        $optionalClaims = [pscustomobject]@{
            saml2Token = @([pscustomobject]@{ name = 'groups'; source = $null; essential = $false; additionalProperties = $props.ToArray() })
        }
        if ($groupClaim.GroupFormat -and $groupClaim.GroupFormat -ne 'sid') {
            $manual.Add('Group names are only emitted for groups synced from on-premises AD.')
        }
    }

    foreach ($rule in @($r.IssuanceRules) + @($r.AuthorizationRules)) {
        if ($rule.EntraSupport -ne 'Supported') { $manual.Add("Rule '$($rule.Name)' [$($rule.Kind)]: $($rule.Notes -join ' ')") }
    }
    foreach ($b in $r.Blockers) { if ($b -notlike 'Claim rule *') { $manual.Add("BLOCKER: $b") } }

    $sha = 'SHA-256'
    if ("$($r.SignatureAlgorithm)" -match 'sha1') {
        $manual.Add('ADFS signed with SHA-1. Entra defaults to SHA-256; only switch the app to SHA-1 if it cannot accept SHA-256.')
    }

    $ssoMode = 'saml'
    if ($r.Protocol -eq 'OIDC') {
        $ssoMode = $null
        $manual.Add('OIDC/OAuth app: create an app registration instead of a SAML enterprise app.')
    }

    $policy = $null
    if ($schema.Count -gt 0) {
        $definition = [pscustomobject]@{
            ClaimsMappingPolicy = [pscustomobject]@{ Version = 1; IncludeBasicClaimSet = 'true'; ClaimsSchema = $schema.ToArray() }
        }
        $policy = [pscustomobject]@{
            displayName = "ADFS migration - $($r.Name)"
            definition  = @(ConvertTo-Json -InputObject $definition -Depth 10 -Compress)
            claimsSchema = $schema.ToArray()
        }
    }

    $encryption = [pscustomobject]@{ enabled = $false; certificate = $null }
    if ($r.EncryptClaims -and $r.EncryptionCertificate) {
        $encryption = [pscustomobject]@{ enabled = $true; certificate = $r.EncryptionCertificate }
        $manual.Add('Upload the token encryption certificate and select it as the active encryption key.')
    }

    $nameIdFormat = $r.NameIdFormat
    if (-not $nameIdFormat) { $nameIdFormat = 'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified' }

    [pscustomobject]@{
        generatedBy           = 'AdfsToEntra'
        generatedAt           = (Get-Date).ToUniversalTime().ToString('o')
        sourceRelyingParty    = $r.Name
        readinessScore        = $r.Score
        readinessStatus       = $r.Status
        protocol              = $r.Protocol
        displayName           = $r.Name
        template              = [pscustomobject]@{ id = $script:NonGalleryTemplateId; name = 'Non-gallery application' }
        application           = [pscustomobject]@{
            identifierUris        = @($r.Identifiers)
            web                   = [pscustomobject]@{ redirectUris = @($r.ReplyUrls); logoutUrl = $r.LogoutUrl }
            groupMembershipClaims = $groupMembershipClaims
            optionalClaims        = $optionalClaims
        }
        servicePrincipal      = [pscustomobject]@{
            preferredSingleSignOnMode = $ssoMode
            appRoleAssignmentRequired = [bool]$r.Authorization.AppRoleAssignmentRequired
            notes                     = "Migrated from ADFS relying party trust '$($r.Name)'."
        }
        saml                  = [pscustomobject]@{
            nameIdFormat       = $nameIdFormat
            signingAlgorithm   = $sha
            signingCertificate = "CN=$($r.Name) SSO"
            tokenEncryption    = $encryption
        }
        claimsMappingPolicy   = $policy
        assignments           = [pscustomobject]@{ groups = @($r.Authorization.GroupsToAssign) }
        conditionalAccess     = @($r.Authorization.ConditionalAccess)
        manualSteps           = $manual.ToArray()
    }
}

function ConvertTo-ReadinessRow {
    param($Readiness)
    $r = $Readiness
    [pscustomobject]@{
        Name               = $r.Name
        Status             = $r.Status
        Score              = $r.Score
        Category           = $r.Category
        Protocol           = $r.Protocol
        Enabled            = $r.Enabled
        Identifiers        = ($r.Identifiers -join '; ')
        ReplyUrls          = ($r.ReplyUrls -join '; ')
        IssuanceRules      = @($r.IssuanceRules).Count
        UnsupportedRules   = @($r.IssuanceRules | Where-Object { $_.EntraSupport -eq 'Unsupported' }).Count
        RulesNeedingChange = @($r.IssuanceRules | Where-Object { $_.EntraSupport -eq 'SupportedWithChanges' }).Count
        AccessModel        = $r.Authorization.Model
        ConditionalAccess  = ($r.Authorization.ConditionalAccess -join ' | ')
        Blockers           = ($r.Blockers -join ' | ')
        Warnings           = ($r.Warnings -join ' | ')
    }
}
