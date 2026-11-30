# Parser for the ADFS claim rule language.
# It does not try to be a full grammar: it splits a rule set into rules, pulls out the
# parts that decide how a rule moves to Entra ID, and classifies each rule.

$script:StringLiteral = '"(?:[^"\\]|\\.)*"'

function Split-AdfsClaimRuleSet {
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()][string]$RuleSet)

    if ([string]::IsNullOrWhiteSpace($RuleSet)) { return }

    $sb = New-Object System.Text.StringBuilder
    $inString = $false
    $depth = 0
    $i = 0
    while ($i -lt $RuleSet.Length) {
        $ch = $RuleSet[$i]
        if ($inString) {
            [void]$sb.Append($ch)
            if ($ch -eq '\' -and ($i + 1) -lt $RuleSet.Length) {
                [void]$sb.Append($RuleSet[$i + 1])
                $i += 2
                continue
            }
            if ($ch -eq '"') { $inString = $false }
        }
        elseif ($ch -eq '"') { $inString = $true; [void]$sb.Append($ch) }
        elseif ($ch -eq '(') { $depth++; [void]$sb.Append($ch) }
        elseif ($ch -eq ')') { $depth--; [void]$sb.Append($ch) }
        elseif ($ch -eq ';' -and $depth -le 0) {
            $text = $sb.ToString().Trim()
            if ($text) { $text }
            [void]$sb.Clear()
        }
        else { [void]$sb.Append($ch) }
        $i++
    }
    $tail = $sb.ToString().Trim()
    if ($tail) { $tail }
}

function Get-TopLevelIndex {
    param([string]$Text, [string]$Token)
    $inString = $false
    for ($i = 0; $i -lt $Text.Length; $i++) {
        $ch = $Text[$i]
        if ($inString) {
            if ($ch -eq '\') { $i++; continue }
            if ($ch -eq '"') { $inString = $false }
            continue
        }
        if ($ch -eq '"') { $inString = $true; continue }
        if ([string]::CompareOrdinal($Text, $i, $Token, 0, $Token.Length) -eq 0) { return $i }
    }
    return -1
}

function New-ClaimSource {
    param([string]$Source, [string]$Attribute, [string]$GroupFormat, [string]$Value, [string]$Reason)
    @{ Source = $Source; Attribute = $Attribute; GroupFormat = $GroupFormat; Value = $Value; Reason = $Reason }
}

function ConvertTo-ManualSource {
    # Wraps a source so the config generator lists it as a manual step instead of emitting it
    # unconditionally (conditional, filtered or transformed claims).
    param($SourceInfo, [string]$Reason, [string]$Value)
    $attr = $null
    if ($SourceInfo) { $attr = $SourceInfo.Attribute; if (-not $Value) { $Value = $SourceInfo.Value } }
    New-ClaimSource -Source 'manual' -Attribute $attr -Value $Value -Reason $Reason
}

function Resolve-AdfsClaimSource {
    param([string]$ClaimType, [hashtable]$KnownClaims)
    if ($KnownClaims -and $KnownClaims.ContainsKey($ClaimType)) { return $KnownClaims[$ClaimType] }
    if ($script:ClaimTypeToEntra.ContainsKey($ClaimType)) {
        $v = $script:ClaimTypeToEntra[$ClaimType]
        if ($v -like 'GROUPS:*') { return (New-ClaimSource -Source 'groups' -GroupFormat $v.Substring(7)) }
        return (New-ClaimSource -Source 'user' -Attribute $v)
    }
    return $null
}

function Resolve-LdapAttribute {
    param([string]$Attribute)
    $key = $Attribute.Trim().ToLowerInvariant()
    if ($key -match '^(tokengroups|memberof)') {
        $format = 'netbios_domain_and_sam_account_name'
        if ($key -match 'samaccountname') { $format = 'sam_account_name' }
        elseif ($key -match 'longdomainqualifiedname') { $format = 'dns_domain_and_sam_account_name' }
        elseif ($key -match 'domainqualifiedname') { $format = 'netbios_domain_and_sam_account_name' }
        elseif ($key -match 'distinguishedname' -or $key -eq 'memberof') { $format = 'distinguished_name' }
        return (New-ClaimSource -Source 'groups' -GroupFormat $format)
    }
    if ($script:LdapToEntra.ContainsKey($key)) { return (New-ClaimSource -Source 'user' -Attribute $script:LdapToEntra[$key]) }
    return $null
}

function New-ProducedClaim {
    param([string]$ClaimType, $SourceInfo, [string]$NameIdFormat, [string]$LdapAttribute)
    $src = 'unknown'; $attr = $null; $fmt = $null; $val = $null; $reason = $null
    if ($SourceInfo) {
        $src = $SourceInfo.Source; $attr = $SourceInfo.Attribute; $fmt = $SourceInfo.GroupFormat; $val = $SourceInfo.Value; $reason = $SourceInfo.Reason
    }
    [pscustomobject]@{
        ClaimType      = $ClaimType
        Source         = $src
        EntraAttribute = $attr
        GroupFormat    = $fmt
        Value          = $val
        NameIdFormat   = $NameIdFormat
        LdapAttribute  = $LdapAttribute
        ManualReason   = $reason
    }
}

function ConvertFrom-AdfsClaimRule {
    <#
    .SYNOPSIS
    Parses and classifies a single ADFS claim rule.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$RuleText,
        [int]$Index = 1,
        [hashtable]$KnownClaims = @{}
    )

    $annotations = @{}
    foreach ($m in [regex]::Matches($RuleText, '(?m)^\s*@(\w+)\s*=\s*("(?:[^"\\]|\\.)*")')) {
        $annotations[$m.Groups[1].Value] = $m.Groups[2].Value.Trim('"')
    }
    $body = [regex]::Replace($RuleText, '(?m)^\s*@\w+\s*=\s*"(?:[^"\\]|\\.)*"\s*$', '').Trim()
    if (-not $body) { return }

    $name = $annotations['RuleName']
    if (-not $name) { $name = "Rule $Index" }

    $notes = New-Object System.Collections.Generic.List[string]
    $produced = New-Object System.Collections.Generic.List[object]
    $kind = 'Unknown'
    $support = 'Unsupported'
    $verb = $null
    $groupValues = @()
    $condTypes = @()

    $arrow = Get-TopLevelIndex -Text $body -Token '=>'
    $actionMatch = $null
    if ($arrow -ge 0) {
        $condText = $body.Substring(0, $arrow).Trim()
        $actionText = $body.Substring($arrow + 2).Trim()
        $actionMatch = [regex]::Match($actionText, '(?is)^(issue|add)\s*\((.*)\)\s*$')
    }

    if (-not $actionMatch -or -not $actionMatch.Success) {
        $kind = 'Unparsed'
        $notes.Add('Could not parse this rule; review it by hand.')
    }
    else {
        $verb = $actionMatch.Groups[1].Value.ToLowerInvariant()
        $actionArgs = $actionMatch.Groups[2].Value

        # ---- conditions ----
        $condNoStr = [regex]::Replace($condText, $script:StringLiteral, '""')
        $condCount = ([regex]::Matches($condNoStr, '\[')).Count
        $hasNotExists = $condNoStr -match '\bNOT\s+EXISTS\b'
        $hasExists = (-not $hasNotExists) -and ($condNoStr -match '\bEXISTS\b')
        $hasAggregate = $condNoStr -match '\bcount\s*\('
        $hasOr = $condNoStr -match '\|\|'
        $hasRegexCond = $condNoStr -match '=~|!~'
        $condTypes = @([regex]::Matches($condText, '(?i)\bType\s*(?:==|=~)\s*"([^"]+)"') | ForEach-Object { $_.Groups[1].Value })
        $condValues = @([regex]::Matches($condText, '(?i)\bValue\s*(==|=~|!=|!~)\s*("(?:[^"\\]|\\.)*")') |
            ForEach-Object { [pscustomobject]@{ Operator = $_.Groups[1].Value; Value = $_.Groups[2].Value.Trim('"') } })
        $isComplex = ($condCount -gt 1) -or $hasNotExists -or $hasExists -or $hasAggregate -or $hasOr
        $onGroups = ($condTypes.Count -gt 0) -and (@($condTypes | Where-Object { $script:GroupClaimTypes -notcontains $_ }).Count -eq 0)
        $onRequestContext = @($condTypes | Where-Object { $_ -match 'requestcontext|insidecorporatenetwork|x-ms-' }).Count -gt 0
        if ($onGroups) { $groupValues = @($condValues | Where-Object { $_.Operator -eq '==' } | ForEach-Object { $_.Value }) }

        # ---- action ----
        $store = $null; $query = $null; $types = @()
        $m = [regex]::Match($actionArgs, '(?i)\bstore\s*=\s*"([^"]+)"'); if ($m.Success) { $store = $m.Groups[1].Value }
        $m = [regex]::Match($actionArgs, '(?i)\bquery\s*=\s*("(?:[^"\\]|\\.)*")'); if ($m.Success) { $query = $m.Groups[1].Value.Trim('"') }
        $m = [regex]::Match($actionArgs, '(?is)\btypes\s*=\s*\((.*?)\)')
        if ($m.Success) { $types = @([regex]::Matches($m.Groups[1].Value, '"([^"]+)"') | ForEach-Object { $_.Groups[1].Value }) }
        $passThrough = $actionArgs -match '^\s*claim\s*=\s*c\d*\s*$'
        $outType = $null
        $m = [regex]::Match($actionArgs, '(?i)(?<![\w.])Type\s*=\s*"([^"]+)"'); if ($m.Success) { $outType = $m.Groups[1].Value }
        $valueLiteral = $null
        $m = [regex]::Match($actionArgs, '(?i)(?<![\w.])Value\s*=\s*("(?:[^"\\]|\\.)*")\s*(,|$)'); if ($m.Success) { $valueLiteral = $m.Groups[1].Value.Trim('"') }
        $valueFromClaim = $actionArgs -match '(?<![\w.])Value\s*=\s*c\d*\.Value\s*(,|$)'
        $hasRegexReplace = $actionArgs -match '\bRegExReplace\s*\('
        $hasConcat = $actionArgs -match '(?<![\w.])Value\s*=\s*(?:c\d*\.Value|"(?:[^"\\]|\\.)*")\s*\+'
        $nameIdFormat = $null
        $m = [regex]::Match($actionArgs, '(?i)claimproperties/format"\]\s*=\s*"([^"]+)"'); if ($m.Success) { $nameIdFormat = $m.Groups[1].Value }

        if ($store) {
            if ($store -eq 'Active Directory') {
                $kind = 'LdapAttributes'
                $support = 'Supported'
                $parts = @()
                if ($query) { $parts = $query.Split(';') }
                if ($parts.Count -ne 3) {
                    $support = 'Unsupported'; $notes.Add("Unexpected LDAP query format '$query'.")
                }
                else {
                    if ($parts[0].Trim()) {
                        $support = 'Unsupported'; $notes.Add("Custom LDAP filter '$($parts[0])' has no Entra ID equivalent.")
                    }
                    $attrs = @($parts[1].Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ })
                    if ($attrs.Count -ne $types.Count) { $notes.Add("LDAP query returns $($attrs.Count) attributes but the rule maps $($types.Count) claim types.") }
                    for ($i = 0; $i -lt [Math]::Min($attrs.Count, $types.Count); $i++) {
                        $src = Resolve-LdapAttribute -Attribute $attrs[$i]
                        if (-not $src) {
                            if ($support -eq 'Supported') { $support = 'SupportedWithChanges' }
                            $notes.Add("AD attribute '$($attrs[$i])' has no built-in Entra source; sync it as a directory extension with Entra Connect.")
                        }
                        elseif ($src.GroupFormat -eq 'distinguished_name') {
                            if ($support -eq 'Supported') { $support = 'SupportedWithChanges' }
                            $notes.Add("'$($attrs[$i])' returns group DNs, which Entra ID cannot emit; pick sAMAccountName or SID group claims.")
                        }
                        $produced.Add((New-ProducedClaim -ClaimType $types[$i] -SourceInfo $src -LdapAttribute $attrs[$i]))
                    }
                }
            }
            else {
                $kind = 'CustomAttributeStore'
                $notes.Add("Attribute store '$store' (SQL, LDAP or custom) has no Entra ID equivalent. Move the data into Entra (extension attributes) or into the app.")
                foreach ($t in $types) { $produced.Add((New-ProducedClaim -ClaimType $t -SourceInfo $null)) }
            }
        }
        elseif ($outType -eq $script:PermitClaimType) {
            if ($condCount -eq 0) { $kind = 'PermitAll'; $support = 'Supported' }
            elseif ($onGroups -and -not $isComplex -and $groupValues.Count -gt 0) {
                $kind = 'PermitByGroup'; $support = 'SupportedWithChanges'
                $notes.Add('Require user assignment and assign these groups to the enterprise app.')
            }
            else {
                $kind = 'PermitConditional'
                $notes.Add('Conditional permit rule; rebuild as a Conditional Access policy.')
            }
        }
        elseif ($outType -eq $script:DenyClaimType) {
            $kind = 'Deny'
            if ($isComplex) { $notes.Add('Complex deny rule; rebuild as Conditional Access by hand.') }
            else {
                $support = 'SupportedWithChanges'
                if ($onRequestContext) { $notes.Add('Network-based deny; use a Conditional Access policy with named locations.') }
                else { $notes.Add('Use a Conditional Access block policy scoped to the same users or groups.') }
            }
        }
        elseif ($outType -eq $script:AuthMethodClaimType -and $valueLiteral -match 'multipleauthn') {
            $kind = 'RequireMfa'; $support = 'SupportedWithChanges'
            if ($onRequestContext) { $notes.Add('MFA from outside the corporate network; Conditional Access with named locations.') }
            else { $notes.Add('Require MFA with a Conditional Access policy.') }
        }
        elseif ($isComplex) {
            $kind = 'Complex'
            $notes.Add('Multiple, EXISTS/NOT EXISTS or aggregate conditions cannot be expressed in Entra claims configuration.')
            if ($outType) { $produced.Add((New-ProducedClaim -ClaimType $outType -SourceInfo $null)) }
        }
        elseif ($onRequestContext) {
            $kind = 'Complex'
            $notes.Add('Claim issued based on request context (network, proxy, client IP); Entra ID has no equivalent in token claims.')
            if ($outType) { $produced.Add((New-ProducedClaim -ClaimType $outType -SourceInfo $null)) }
        }
        elseif ($hasRegexReplace -or $hasRegexCond) {
            $kind = 'Regex'; $support = 'SupportedWithChanges'
            $notes.Add('Rebuild with an Entra regex-based claims transformation and test the output.')
            $inType = $condTypes | Select-Object -First 1
            $src = $null
            if ($inType) { $src = Resolve-AdfsClaimSource -ClaimType $inType -KnownClaims $KnownClaims }
            $claimType = $outType
            if (-not $claimType) { $claimType = $inType }
            $src = ConvertTo-ManualSource -SourceInfo $src -Reason 'needs a regex claims transformation'
            if ($claimType) { $produced.Add((New-ProducedClaim -ClaimType $claimType -SourceInfo $src)) }
        }
        elseif ($hasConcat) {
            $kind = 'Concatenation'; $support = 'SupportedWithChanges'
            $notes.Add('Value built by concatenation; use the Entra Join() claims transformation.')
            if ($outType) { $produced.Add((New-ProducedClaim -ClaimType $outType -SourceInfo $null)) }
        }
        elseif ($passThrough) {
            $inType = $condTypes | Select-Object -First 1
            if (-not $inType) {
                $kind = 'PassThrough'
                $notes.Add('Passes through every incoming claim; list the claims the app actually needs.')
            }
            else {
                $kind = 'PassThrough'; $support = 'Supported'
                if (@($condValues).Count -gt 0) {
                    $kind = 'FilteredPassThrough'; $support = 'SupportedWithChanges'
                    $notes.Add('Pass-through filtered on value; use group filtering or a claim condition in Entra.')
                }
                $src = Resolve-AdfsClaimSource -ClaimType $inType -KnownClaims $KnownClaims
                if (-not $src) {
                    $support = 'SupportedWithChanges'
                    $notes.Add("Incoming claim '$inType' has no direct Entra ID source.")
                }
                elseif ($inType -match 'windowsaccountname$') {
                    $notes.Add('Entra emits sAMAccountName without the DOMAIN\ prefix; use user.netbiosname + Join() if the app needs it.')
                }
                if ($src -and $kind -eq 'FilteredPassThrough') { $src = ConvertTo-ManualSource -SourceInfo $src -Reason 'only some values are passed through (filter)' }
                $produced.Add((New-ProducedClaim -ClaimType $inType -SourceInfo $src))
            }
        }
        elseif ($outType -and $valueFromClaim) {
            $kind = 'Transform'; $support = 'Supported'
            $inType = $condTypes | Select-Object -First 1
            $src = $null
            if ($inType) { $src = Resolve-AdfsClaimSource -ClaimType $inType -KnownClaims $KnownClaims }
            if (-not $src) {
                $support = 'SupportedWithChanges'
                $notes.Add("Incoming claim '$inType' has no direct Entra ID source.")
            }
            if (@($condValues).Count -gt 0) {
                $support = 'SupportedWithChanges'
                $notes.Add('Transform filtered on value; use a claim condition in Entra.')
                $src = ConvertTo-ManualSource -SourceInfo $src -Reason 'issued only for some values (filter)'
            }
            $produced.Add((New-ProducedClaim -ClaimType $outType -SourceInfo $src -NameIdFormat $nameIdFormat))
        }
        elseif ($outType -and $null -ne $valueLiteral) {
            $constant = New-ClaimSource -Source 'constant' -Value $valueLiteral
            if ($condCount -eq 0) {
                $kind = 'StaticValue'; $support = 'Supported'
            }
            elseif ($onGroups -and $groupValues.Count -gt 0) {
                $kind = 'GroupToClaim'; $support = 'SupportedWithChanges'
                $notes.Add("Emit '$valueLiteral' for members of a group: use an app role assigned to the group, or a group-scoped claim condition.")
                $constant = ConvertTo-ManualSource -SourceInfo $constant -Reason "value '$valueLiteral' only for members of group(s) $($groupValues -join ', ')"
            }
            else {
                $kind = 'ConditionalValue'; $support = 'SupportedWithChanges'
                $notes.Add('Constant value issued under a condition; use an Entra claim condition (user type / group scope) if it fits.')
                $constant = ConvertTo-ManualSource -SourceInfo $constant -Reason "value '$valueLiteral' only when the rule condition matches"
            }
            $produced.Add((New-ProducedClaim -ClaimType $outType -SourceInfo $constant -NameIdFormat $nameIdFormat))
        }
        else {
            $notes.Add('Rule shape not recognised; review it by hand.')
        }

        if ($verb -eq 'add' -and $kind -ne 'Unparsed') {
            $notes.Add('add() makes an intermediate claim that is not sent to the app.')
        }
    }

    $emitted = @()
    if ($verb -eq 'issue') { $emitted = $produced.ToArray() }

    [pscustomobject]@{
        Index          = $Index
        Name           = $name
        Template       = $annotations['RuleTemplate']
        Action         = $verb
        Kind           = $kind
        EntraSupport   = $support
        Notes          = $notes.ToArray()
        ConditionTypes = @($condTypes)
        GroupValues    = @($groupValues)
        ProducedClaims = $produced.ToArray()
        EmittedClaims  = $emitted
        RuleText       = $RuleText
    }
}
