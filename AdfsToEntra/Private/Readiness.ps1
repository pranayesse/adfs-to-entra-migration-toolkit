# Readiness scoring. Each relying party starts at 100 and loses points per finding.
# Blockers force the status to Blocked no matter the score.

$script:Penalty = @{
    UnsupportedRule      = 20
    RuleNeedsChanges     = 5
    ArtifactBinding      = 20
    InsecureReplyUrl     = 15
    NoReplyUrl           = 20
    WsFed                = 5
    Oidc                 = 10
    Sha1                 = 5
    TokenEncryption      = 5
    ExternalClaimsProvider = 15
    CustomAccessPolicy   = 10
    UnsupportedAuthzRule = 15
    AuthzNeedsChanges    = 5
    Mfa                  = 5
}

function Test-PlatformRelyingParty {
    param($RelyingParty)
    foreach ($id in @($RelyingParty.identifiers)) {
        foreach ($p in $script:PlatformIdentifierPatterns) { if ("$id" -match $p) { return $true } }
    }
    return ($RelyingParty.name -match '^(Microsoft Office 365 Identity Platform|Device Registration Service)')
}

function Get-PolicyGroups {
    param($Parameters)
    if (-not $Parameters) { return @() }
    if ($Parameters -is [string]) { return @($Parameters) }
    @($Parameters.PSObject.Properties | ForEach-Object { $_.Value } | ForEach-Object { $_ } | Where-Object { $_ })
}

function Resolve-AuthorizationModel {
    param($RelyingParty, [object[]]$AuthorizationRules, [object[]]$AdditionalRules)

    $model = 'Everyone'
    $assignmentRequired = $false
    $groups = New-Object System.Collections.Generic.List[string]
    $ca = New-Object System.Collections.Generic.List[string]
    $warnings = New-Object System.Collections.Generic.List[string]
    $penalty = 0

    $policy = $RelyingParty.accessControlPolicyName
    if ($policy) {
        $policyGroups = @(Get-PolicyGroups $RelyingParty.accessControlPolicyParameters)
        switch -Regex ($policy) {
            '^Permit everyone$' { break }
            '^Permit specific group$' {
                $model = 'AssignedGroups'; $assignmentRequired = $true
                foreach ($g in $policyGroups) { $groups.Add($g) }
                break
            }
            '^Permit everyone and require MFA for specific group$' {
                $ca.Add("Require MFA for members of: $($policyGroups -join ', ')"); break
            }
            '^Permit everyone and require MFA from extranet access$' {
                $ca.Add('Require MFA when the sign-in is outside trusted named locations (corporate egress IPs)'); break
            }
            '^Permit everyone and require MFA from unauthenticated devices$' {
                $ca.Add('Require MFA OR a compliant / hybrid-joined device'); break
            }
            '^Permit everyone and require MFA' {
                $ca.Add('Require MFA for all users of this app'); break
            }
            '^Permit everyone for intranet access$' {
                $ca.Add('Block access from outside trusted named locations'); break
            }
            default {
                $model = 'Custom'
                $penalty += $script:Penalty.CustomAccessPolicy
                $warnings.Add("Custom access control policy '$policy': rebuild it as Conditional Access by hand.")
            }
        }
        if ($ca.Count -gt 0) { $model = 'ConditionalAccess' }
        if ($assignmentRequired -and $ca.Count -gt 0) { $model = 'AssignedGroups+ConditionalAccess' }
    }
    elseif (@($AuthorizationRules).Count -eq 0) {
        $model = 'NoAccess'
        $warnings.Add('No access control policy and no authorization rules: ADFS denies everyone, so the app may be unused.')
    }
    else {
        $permitAll = $false
        foreach ($r in $AuthorizationRules) {
            switch ($r.Kind) {
                'PermitAll' { $permitAll = $true }
                'PermitByGroup' {
                    $assignmentRequired = $true
                    foreach ($g in $r.GroupValues) { $groups.Add($g) }
                }
                'Deny' {
                    $penalty += $script:Penalty.AuthzNeedsChanges
                    $ca.Add("Block policy from deny rule '$($r.Name)': $($r.Notes -join ' ')")
                    if ($r.EntraSupport -eq 'Unsupported') { $penalty += $script:Penalty.UnsupportedAuthzRule - $script:Penalty.AuthzNeedsChanges }
                }
                default {
                    $penalty += $script:Penalty.UnsupportedAuthzRule
                    $warnings.Add("Authorization rule '$($r.Name)' ($($r.Kind)) needs a Conditional Access rebuild.")
                }
            }
        }
        if ($permitAll) { $assignmentRequired = $false; $groups.Clear() }
        if ($assignmentRequired) { $model = 'AssignedGroups' }
        if ($ca.Count -gt 0) { $model = if ($assignmentRequired) { 'AssignedGroups+ConditionalAccess' } else { 'ConditionalAccess' } }
    }

    foreach ($r in @($AdditionalRules)) {
        $penalty += $script:Penalty.Mfa
        if ($r.Kind -eq 'RequireMfa') { $ca.Add("From additional authentication rule '$($r.Name)': $($r.Notes -join ' ')") }
        else { $warnings.Add("Additional authentication rule '$($r.Name)' ($($r.Kind)) needs review.") }
    }

    [pscustomobject]@{
        Model                     = $model
        AppRoleAssignmentRequired = $assignmentRequired
        GroupsToAssign            = @($groups | Select-Object -Unique)
        ConditionalAccess         = $ca.ToArray()
        Warnings                  = $warnings.ToArray()
        Penalty                   = $penalty
    }
}

function Measure-RelyingPartyReadiness {
    param([Parameter(Mandatory)]$RelyingParty)

    $rp = $RelyingParty
    $blockers = New-Object System.Collections.Generic.List[string]
    $warnings = New-Object System.Collections.Generic.List[string]
    $score = 100

    $known = @{}
    $issuance = @(ConvertFrom-AdfsClaimRuleSet -RuleSet $rp.issuanceTransformRules -KnownClaims $known)
    $authzRules = @(ConvertFrom-AdfsClaimRuleSet -RuleSet $rp.issuanceAuthorizationRules)
    $additional = @(ConvertFrom-AdfsClaimRuleSet -RuleSet $rp.additionalAuthenticationRules)

    foreach ($r in $issuance) {
        if ($r.EntraSupport -eq 'Unsupported') {
            $score -= $script:Penalty.UnsupportedRule
            $blockers.Add("Claim rule '$($r.Name)' [$($r.Kind)]: $($r.Notes -join ' ')")
        }
        elseif ($r.EntraSupport -eq 'SupportedWithChanges') {
            $score -= $script:Penalty.RuleNeedsChanges
            $warnings.Add("Claim rule '$($r.Name)' [$($r.Kind)]: $($r.Notes -join ' ')")
        }
    }

    $auth = Resolve-AuthorizationModel -RelyingParty $rp -AuthorizationRules $authzRules -AdditionalRules $additional
    $score -= $auth.Penalty
    foreach ($w in $auth.Warnings) { $warnings.Add($w) }

    $samlEndpoints = @($rp.samlEndpoints | Where-Object { $_ })
    $acs = @($samlEndpoints | Where-Object { $_.protocol -match 'AssertionConsumer' } | Sort-Object { -[int][bool]$_.isDefault }, index)
    $replyUrls = New-Object System.Collections.Generic.List[string]
    foreach ($e in $acs) { if ($e.binding -ne 'Artifact' -and -not $replyUrls.Contains($e.location)) { $replyUrls.Add($e.location) } }
    if ($rp.wsFedEndpoint -and -not $replyUrls.Contains($rp.wsFedEndpoint)) { $replyUrls.Add($rp.wsFedEndpoint) }
    $logout = @($samlEndpoints | Where-Object { $_.protocol -match 'Logout' } | Select-Object -First 1 | ForEach-Object { $_.location })

    if (@($acs | Where-Object { $_.binding -eq 'Artifact' }).Count -gt 0) {
        $score -= $script:Penalty.ArtifactBinding
        $blockers.Add('Uses SAML artifact binding, which Entra ID does not support. The app must switch to HTTP-POST or Redirect.')
    }
    $insecure = @($replyUrls | Where-Object { $_ -match '^http://' -and $_ -notmatch '^http://(localhost|127\.0\.0\.1)(:|/|$)' })
    if ($insecure.Count -gt 0) {
        $score -= $script:Penalty.InsecureReplyUrl
        $blockers.Add("Reply URL(s) not HTTPS: $($insecure -join ', '). Entra ID requires HTTPS.")
    }
    if ($replyUrls.Count -eq 0 -and $rp.protocol -ne 'OIDC') {
        if ($rp.metadataUrl) {
            $warnings.Add("No reply URL in the trust; read it from the federation metadata at $($rp.metadataUrl).")
        }
        else {
            $score -= $script:Penalty.NoReplyUrl
            $blockers.Add('No SAML ACS or WS-Fed endpoint: cannot build a reply URL.')
        }
    }
    if ($rp.protocol -match 'WS-Fed') {
        $score -= $script:Penalty.WsFed
        $warnings.Add('WS-Federation: Entra ID answers WS-Fed sign-ins for SAML-configured apps, but test the app (wtrealm must match the identifier).')
    }
    if ($rp.protocol -eq 'OIDC') {
        $score -= $script:Penalty.Oidc
        $warnings.Add('OAuth/OIDC application group: re-register as an Entra app registration. Client secrets and redirect URIs must be set again.')
    }
    if ("$($rp.signatureAlgorithm)" -match 'sha1') {
        $score -= $script:Penalty.Sha1
        $warnings.Add('Signs with SHA-1. Entra ID can, but confirm the app accepts SHA-256 and switch.')
    }
    if ($rp.encryptClaims -and $rp.encryptionCertificate) {
        $score -= $script:Penalty.TokenEncryption
        $warnings.Add("Token encryption is on: upload the encryption certificate ($($rp.encryptionCertificate.subject)) to the Entra app.")
    }
    $providers = @($rp.claimsProviderName | Where-Object { $_ -and $_ -ne 'Active Directory' })
    if ($providers.Count -gt 0) {
        $score -= $script:Penalty.ExternalClaimsProvider
        $warnings.Add("Uses non-AD claims provider(s) $($providers -join ', '): set up B2B / external identity federation in Entra.")
    }
    if (@($rp.requestSigningCertificates).Count -gt 0) {
        $warnings.Add('The app signs its requests; upload the verification certificate in the Entra SAML settings.')
    }
    if ([int]$rp.tokenLifetime -gt 0) {
        $warnings.Add("Custom token lifetime ($($rp.tokenLifetime) min). Entra SAML tokens last about 1 hour by default.")
    }

    $score = [Math]::Max(0, [Math]::Min(100, $score))

    $category = 'EnterpriseApp'
    if (Test-PlatformRelyingParty $rp) { $category = 'MicrosoftPlatform' }
    elseif ($rp.protocol -eq 'OIDC') { $category = 'AppRegistration' }

    if ($category -eq 'MicrosoftPlatform') { $status = 'NotApplicable' }
    elseif (-not $rp.enabled) { $status = 'Disabled' }
    elseif ($blockers.Count -gt 0 -or $score -lt 50) { $status = 'Blocked' }
    elseif ($score -ge 80) { $status = 'Ready' }
    else { $status = 'NeedsWork' }

    if ($status -eq 'NotApplicable') {
        $blockers.Clear(); $warnings.Clear()
        $warnings.Add('Microsoft platform trust: it goes away when the domain is converted from federated to managed (PHS/PTA, staged rollout).')
    }
    if ($status -eq 'Disabled') {
        $warnings.Add('Trust is disabled in ADFS: confirm with the owner and decommission instead of migrating.')
    }

    $emitted = @($issuance | ForEach-Object { $_.EmittedClaims } | Where-Object { $_ })
    $nameIdFormat = @($emitted | Where-Object { $_.ClaimType -eq $script:NameIdClaimType -and $_.NameIdFormat } | Select-Object -First 1 | ForEach-Object { $_.NameIdFormat })

    [pscustomobject]@{
        Name                  = $rp.name
        Kind                  = $rp.kind
        Enabled               = $rp.enabled
        Protocol              = $rp.protocol
        Category              = $category
        Score                 = $score
        Status                = $status
        Identifiers           = @($rp.identifiers)
        ReplyUrls             = $replyUrls.ToArray()
        LogoutUrl             = $(if ($logout) { $logout[0] } else { $null })
        Blockers              = $blockers.ToArray()
        Warnings              = $warnings.ToArray()
        Authorization         = $auth
        IssuanceRules         = $issuance
        AuthorizationRules    = $authzRules
        AdditionalAuthRules   = $additional
        EmittedClaims         = $emitted
        NameIdFormat          = $(if ($nameIdFormat) { $nameIdFormat[0] } else { $null })
        SignatureAlgorithm    = $rp.signatureAlgorithm
        EncryptClaims         = [bool]$rp.encryptClaims
        EncryptionCertificate = $rp.encryptionCertificate
    }
}
