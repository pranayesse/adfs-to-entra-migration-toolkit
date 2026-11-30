# Converts ADFS objects (or look-alike test objects) into the inventory JSON schema.

function ConvertTo-AdfsCertificateInfo {
    param($Certificate)
    if (-not $Certificate) { return $null }
    $notAfter = $null
    if ($Certificate.NotAfter) { $notAfter = ([datetime]$Certificate.NotAfter).ToString('o') }
    $raw = $null
    if ($Certificate.RawData) { $raw = [Convert]::ToBase64String([byte[]]$Certificate.RawData) }
    [pscustomobject]@{
        subject    = "$($Certificate.Subject)"
        thumbprint = "$($Certificate.Thumbprint)"
        notAfter   = $notAfter
        rawData    = $raw
    }
}

function ConvertTo-PlainValue {
    # Access control policy parameters come back as a dictionary-like object; flatten it.
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [System.Collections.IDictionary]) {
        $h = [ordered]@{}
        foreach ($k in $Value.Keys) { $h["$k"] = @($Value[$k] | ForEach-Object { "$_" }) }
        return [pscustomobject]$h
    }
    return "$Value"
}

function ConvertTo-AdfsInventoryRecord {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, ValueFromPipeline)]$RelyingParty,
        [ValidateSet('RelyingPartyTrust', 'WebApiApplication')][string]$Kind = 'RelyingPartyTrust'
    )
    process {
        $rp = $RelyingParty
        $saml = @(foreach ($ep in @($rp.SamlEndpoints)) {
                if (-not $ep) { continue }
                $resp = $null
                if ($ep.ResponseLocation) { $resp = "$($ep.ResponseLocation)" }
                [pscustomobject]@{
                    binding          = "$($ep.Binding)"
                    protocol         = "$($ep.Protocol)"
                    location         = "$($ep.Location)"
                    responseLocation = $resp
                    index            = [int]$ep.Index
                    isDefault        = [bool]$ep.IsDefault
                }
            })
        $wsfed = $null
        if ($rp.WSFedEndpoint) { $wsfed = "$($rp.WSFedEndpoint)" }

        $hasSaml = @($saml | Where-Object { $_.protocol -match 'AssertionConsumer' }).Count -gt 0
        $protocol = 'Unknown'
        if ($Kind -eq 'WebApiApplication') { $protocol = 'OIDC' }
        elseif ($hasSaml -and $wsfed) { $protocol = 'SAML/WS-Fed' }
        elseif ($hasSaml) { $protocol = 'SAML' }
        elseif ($wsfed) { $protocol = 'WS-Fed' }

        $enabled = $true
        if ($null -ne $rp.Enabled) { $enabled = [bool]$rp.Enabled }

        [pscustomobject]@{
            kind                          = $Kind
            name                          = "$($rp.Name)"
            enabled                       = $enabled
            identifiers                   = @($rp.Identifier | Where-Object { $_ } | ForEach-Object { "$_" })
            protocol                      = $protocol
            wsFedEndpoint                 = $wsfed
            samlEndpoints                 = $saml
            issuanceTransformRules        = "$($rp.IssuanceTransformRules)"
            issuanceAuthorizationRules    = "$($rp.IssuanceAuthorizationRules)"
            additionalAuthenticationRules = "$($rp.AdditionalAuthenticationRules)"
            accessControlPolicyName       = $rp.AccessControlPolicyName
            accessControlPolicyParameters = ConvertTo-PlainValue $rp.AccessControlPolicyParameters
            claimsProviderName            = @($rp.ClaimsProviderName | Where-Object { $_ } | ForEach-Object { "$_" })
            signatureAlgorithm            = $rp.SignatureAlgorithm
            encryptClaims                 = [bool]$rp.EncryptClaims
            encryptionCertificate         = ConvertTo-AdfsCertificateInfo $rp.EncryptionCertificate
            requestSigningCertificates    = @(foreach ($c in @($rp.RequestSigningCertificate)) { if ($c) { ConvertTo-AdfsCertificateInfo $c } })
            tokenLifetime                 = [int]$rp.TokenLifetime
            metadataUrl                   = $(if ($rp.MetadataUrl) { "$($rp.MetadataUrl)" } else { $null })
            samlResponseSignature         = $rp.SamlResponseSignature
            notes                         = $rp.Notes
            applicationGroupIdentifier    = $rp.ApplicationGroupIdentifier
        }
    }
}

function New-AdfsInventory {
    param($Farm, [object[]]$RelyingParties)
    [pscustomobject]@{
        schemaVersion  = '1.0'
        tool           = 'AdfsToEntra'
        exportedAt     = (Get-Date).ToUniversalTime().ToString('o')
        farm           = $Farm
        relyingParties = @($RelyingParties)
    }
}

function Save-JsonFile {
    param($InputObject, [string]$Path, [int]$Depth = 15)
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $json = ConvertTo-Json -InputObject $InputObject -Depth $Depth
    [System.IO.File]::WriteAllText((Resolve-PathSafe $Path), $json, (New-Object System.Text.UTF8Encoding($false)))
}

function Resolve-PathSafe {
    param([string]$Path)
    $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
}

function Get-SafeFileName {
    param([string]$Name)
    $safe = ($Name -replace '[^\w\-. ]', '_').Trim()
    if (-not $safe) { $safe = 'app' }
    $safe
}
