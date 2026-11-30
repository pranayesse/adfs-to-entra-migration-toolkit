function Import-AdfsRelyingPartyInventory {
    <#
    .SYNOPSIS
    Loads an inventory JSON file written by Export-AdfsRelyingPartyInventory.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    $raw = [System.IO.File]::ReadAllText((Resolve-PathSafe $Path))
    $inventory = $raw | ConvertFrom-Json
    if (-not $inventory.relyingParties) { throw "'$Path' is not an AdfsToEntra inventory (no relyingParties)." }
    $inventory
}
