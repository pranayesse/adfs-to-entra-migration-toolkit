function ConvertFrom-AdfsClaimRuleSet {
    <#
    .SYNOPSIS
    Parses an ADFS claim rule set and classifies each rule for Entra ID.

    .DESCRIPTION
    Returns one object per rule with its Kind (LdapAttributes, PassThrough, Transform, Regex,
    CustomAttributeStore, PermitAll, ...), EntraSupport (Supported, SupportedWithChanges,
    Unsupported), notes, and the claims it emits with their Entra source attribute.

    .EXAMPLE
    (Get-AdfsRelyingPartyTrust -Name 'HR Portal').IssuanceTransformRules | ConvertFrom-AdfsClaimRuleSet
    #>
    [CmdletBinding()]
    param(
        [Parameter(ValueFromPipeline)][AllowNull()][AllowEmptyString()][string]$RuleSet,
        # Claims produced by earlier rules (type -> source). Filled in as rules are parsed so
        # later rules that consume them resolve to the right Entra attribute.
        [hashtable]$KnownClaims
    )
    process {
        if ($null -eq $KnownClaims) { $KnownClaims = @{} }
        $i = 0
        foreach ($text in @(Split-AdfsClaimRuleSet -RuleSet $RuleSet)) {
            $i++
            $parsed = ConvertFrom-AdfsClaimRule -RuleText $text -Index $i -KnownClaims $KnownClaims
            if (-not $parsed) { $i--; continue }
            foreach ($c in @($parsed.ProducedClaims)) {
                if ($c.Source -ne 'unknown') {
                    $KnownClaims[$c.ClaimType] = New-ClaimSource -Source $c.Source -Attribute $c.EntraAttribute -GroupFormat $c.GroupFormat -Value $c.Value -Reason $c.ManualReason
                }
            }
            $parsed
        }
    }
}
