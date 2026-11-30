function Get-EntraMigrationReadiness {
    <#
    .SYNOPSIS
    Scores how ready each ADFS relying party is to move to Entra ID.

    .DESCRIPTION
    Each relying party starts at 100. Unsupported claim rules, artifact binding, non-HTTPS
    reply URLs and missing endpoints are blockers. Rules that need rework, WS-Fed, SHA-1,
    token encryption, MFA and custom access policies cost points.

    Status: Ready (>= 80, no blockers), NeedsWork (50-79), Blocked (blocker or < 50),
    Disabled, NotApplicable (Microsoft platform trusts such as Office 365 and DRS).

    .EXAMPLE
    Get-EntraMigrationReadiness -Path .\adfs-inventory.json | Format-Table Name, Status, Score
    #>
    [CmdletBinding(DefaultParameterSetName = 'Path')]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Path', Position = 0)][string]$Path,
        [Parameter(Mandatory, ParameterSetName = 'Inventory', ValueFromPipeline)]$Inventory
    )
    process {
        if ($PSCmdlet.ParameterSetName -eq 'Path') { $Inventory = Import-AdfsRelyingPartyInventory -Path $Path }
        foreach ($rp in @($Inventory.relyingParties)) {
            Write-Verbose "Scoring $($rp.name)"
            Measure-RelyingPartyReadiness -RelyingParty $rp
        }
    }
}
