<#
.SYNOPSIS
Regenerates samples/sample-inventory.json from the lab definitions, through the same
converter Export-AdfsRelyingPartyInventory uses on a real farm.
#>
[CmdletBinding()]
param([string]$Path = (Join-Path $PSScriptRoot '..\samples\sample-inventory.json'))

$root = Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $root 'AdfsToEntra\AdfsToEntra.psd1') -Force
$rps = @(& (Join-Path $PSScriptRoot 'Get-LabRelyingParty.ps1'))
$farm = (Import-PowerShellDataFile (Join-Path $PSScriptRoot 'LabRelyingParties.psd1')).Farm

& (Get-Module AdfsToEntra) {
    param($rps, $farm, $Path)
    $records = @($rps | ForEach-Object { ConvertTo-AdfsInventoryRecord -RelyingParty $_ })
    $inv = New-AdfsInventory -Farm ([pscustomobject]@{ hostName = $farm.HostName; identifier = $farm.Identifier; computerName = 'LAB-ADFS01'; farmBehaviorLevel = '4' }) -RelyingParties $records
    $inv.exportedAt = '2026-11-30T00:00:00.0000000Z'
    Save-JsonFile -InputObject $inv -Path $Path
} $rps $farm $Path

Write-Host "Wrote $Path"
