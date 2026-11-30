function Publish-EntraEnterpriseApp {
    <#
    .SYNOPSIS
    Creates the Entra enterprise app described by a config from New-EntraEnterpriseAppConfig.

    .DESCRIPTION
    Uses Microsoft Graph (Invoke-MgGraphRequest from Microsoft.Graph.Authentication):
      1. instantiate the non-gallery application template
      2. set identifier URIs, reply URLs, logout URL and group claims on the application
      3. set SAML SSO mode and assignment requirement on the service principal
      4. add a SAML token signing certificate
      5. create the claims mapping policy and assign it to the service principal

    It does not assign users or groups and does not create Conditional Access policies;
    those are listed in the config for you to apply. Supports -WhatIf.

    Connect first:
      Connect-MgGraph -Scopes Application.ReadWrite.All, Policy.ReadWrite.ApplicationConfiguration, Policy.Read.All

    .EXAMPLE
    Get-ChildItem .\out\entra-configs\*.json | Publish-EntraEnterpriseApp -WhatIf
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory, ValueFromPipeline)]$Config,
        [switch]$AllowBlocked,
        [switch]$SkipClaimsMappingPolicy,
        [int]$SigningCertificateYears = 3
    )
    begin {
        if (-not (Get-Command Invoke-MgGraphRequest -ErrorAction SilentlyContinue)) {
            throw 'Microsoft.Graph.Authentication is required: Install-Module Microsoft.Graph.Authentication -Scope CurrentUser'
        }
        if (-not $WhatIfPreference -and -not (Get-MgContext)) {
            throw 'Not connected. Run Connect-MgGraph -Scopes Application.ReadWrite.All, Policy.ReadWrite.ApplicationConfiguration, Policy.Read.All'
        }
    }
    process {
        $cfg = $Config
        if ($cfg -is [System.IO.FileInfo]) { $cfg = $cfg.FullName }
        if ($cfg -is [string]) { $cfg = [System.IO.File]::ReadAllText((Resolve-PathSafe $cfg)) | ConvertFrom-Json }

        if ($cfg.readinessStatus -eq 'Blocked' -and -not $AllowBlocked) {
            Write-Warning "Skipping '$($cfg.displayName)': readiness is Blocked. Fix the blockers or pass -AllowBlocked."
            return
        }
        if (-not $cfg.servicePrincipal.preferredSingleSignOnMode) {
            Write-Warning "Skipping '$($cfg.displayName)': not a SAML/WS-Fed app (create an app registration instead)."
            return
        }
        if (-not $PSCmdlet.ShouldProcess($cfg.displayName, 'Create Entra enterprise application')) { return }

        $inst = Invoke-GraphJson -Method POST -Uri "/v1.0/applicationTemplates/$($cfg.template.id)/instantiate" -Body @{ displayName = $cfg.displayName }
        $appId = $inst.application.id
        $spId = $inst.servicePrincipal.id
        Write-Verbose "Created application $appId / service principal $spId"

        $web = @{ redirectUris = @($cfg.application.web.redirectUris) }
        if ($cfg.application.web.logoutUrl) { $web.logoutUrl = $cfg.application.web.logoutUrl }
        $appPatch = @{ identifierUris = @($cfg.application.identifierUris); web = $web }
        if ($cfg.application.groupMembershipClaims) { $appPatch.groupMembershipClaims = $cfg.application.groupMembershipClaims }
        if ($cfg.application.optionalClaims) { $appPatch.optionalClaims = $cfg.application.optionalClaims }
        Invoke-GraphJson -Method PATCH -Uri "/v1.0/applications/$appId" -Body $appPatch | Out-Null

        Invoke-GraphJson -Method PATCH -Uri "/v1.0/servicePrincipals/$spId" -Body @{
            preferredSingleSignOnMode = $cfg.servicePrincipal.preferredSingleSignOnMode
            appRoleAssignmentRequired = [bool]$cfg.servicePrincipal.appRoleAssignmentRequired
            notes                     = $cfg.servicePrincipal.notes
        } | Out-Null

        $cert = Invoke-GraphJson -Method POST -Uri "/v1.0/servicePrincipals/$spId/addTokenSigningCertificate" -Body @{
            displayName = $cfg.saml.signingCertificate
            endDateTime = (Get-Date).ToUniversalTime().AddYears($SigningCertificateYears).ToString('o')
        }

        $policyId = $null
        if ($cfg.claimsMappingPolicy -and -not $SkipClaimsMappingPolicy) {
            $policy = Invoke-GraphJson -Method POST -Uri '/v1.0/policies/claimsMappingPolicies' -Body @{
                displayName           = $cfg.claimsMappingPolicy.displayName
                definition            = @($cfg.claimsMappingPolicy.definition)
                isOrganizationDefault = $false
            }
            $policyId = $policy.id
            Invoke-GraphJson -Method POST -Uri "/v1.0/servicePrincipals/$spId/claimsMappingPolicies/`$ref" -Body @{
                '@odata.id' = "https://graph.microsoft.com/v1.0/policies/claimsMappingPolicies/$policyId"
            } | Out-Null
        }

        [pscustomobject]@{
            DisplayName              = $cfg.displayName
            ApplicationObjectId      = $appId
            AppId                    = $inst.application.appId
            ServicePrincipalId       = $spId
            SigningCertThumbprint    = $cert.thumbprint
            ClaimsMappingPolicyId    = $policyId
            GroupsToAssign           = @($cfg.assignments.groups)
            ConditionalAccessToBuild = @($cfg.conditionalAccess)
            ManualSteps              = @($cfg.manualSteps)
        }
    }
}

function Invoke-GraphJson {
    # Graph call with retries; new objects take a few seconds to replicate.
    param([string]$Method, [string]$Uri, $Body, [int]$Attempts = 6)
    $json = $null
    if ($null -ne $Body) { $json = ConvertTo-Json -InputObject $Body -Depth 10 }
    for ($i = 1; $i -le $Attempts; $i++) {
        try {
            if ($json) { return Invoke-MgGraphRequest -Method $Method -Uri $Uri -Body $json -ContentType 'application/json' }
            return Invoke-MgGraphRequest -Method $Method -Uri $Uri
        }
        catch {
            $msg = "$($_.Exception.Message)"
            if ($i -lt $Attempts -and $msg -match 'NotFound|404|does not exist|Request_ResourceNotFound') {
                Write-Verbose "Graph $Method $Uri not ready (attempt $i); retrying"
                Start-Sleep -Seconds (5 * $i)
                continue
            }
            throw
        }
    }
}
