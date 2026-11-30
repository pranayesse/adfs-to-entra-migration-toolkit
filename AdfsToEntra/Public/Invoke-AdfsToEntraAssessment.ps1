function Invoke-AdfsToEntraAssessment {
    <#
    .SYNOPSIS
    End to end: export (or load) the ADFS inventory, score it, and write the report and Entra configs.

    .DESCRIPTION
    Writes to OutputPath:
      inventory.json     raw ADFS export (only when exporting live)
      readiness.json     full scoring detail
      readiness.csv      one row per relying party
      report.html        readable summary
      entra-configs\     one JSON config per migratable app

    .EXAMPLE
    # On the ADFS server
    Invoke-AdfsToEntraAssessment -OutputPath C:\Temp\adfs-assessment

    .EXAMPLE
    # Anywhere, from a previous export
    Invoke-AdfsToEntraAssessment -InventoryPath .\adfs-inventory.json -OutputPath .\out
    #>
    [CmdletBinding()]
    param(
        [string]$InventoryPath,
        [string]$OutputPath = (Join-Path (Get-Location) ("adfs-entra-assessment-{0:yyyyMMdd-HHmmss}" -f (Get-Date)))
    )

    $out = Resolve-PathSafe $OutputPath
    New-Item -ItemType Directory -Path $out -Force | Out-Null

    if ($InventoryPath) {
        $inventory = Import-AdfsRelyingPartyInventory -Path $InventoryPath
    }
    else {
        $inventory = Export-AdfsRelyingPartyInventory -Path (Join-Path $out 'inventory.json')
    }

    $readiness = @(Get-EntraMigrationReadiness -Inventory $inventory)
    Save-JsonFile -InputObject $readiness -Path (Join-Path $out 'readiness.json') -Depth 12
    $readiness | ForEach-Object { ConvertTo-ReadinessRow $_ } |
        Export-Csv -Path (Join-Path $out 'readiness.csv') -NoTypeInformation -Encoding UTF8
    $configs = @($readiness | New-EntraEnterpriseAppConfig -OutputPath (Join-Path $out 'entra-configs'))
    $html = New-ReadinessHtmlReport -Readiness $readiness
    [System.IO.File]::WriteAllText((Join-Path $out 'report.html'), $html, (New-Object System.Text.UTF8Encoding($false)))

    $summary = [pscustomobject]@{
        OutputPath    = $out
        RelyingParties = $readiness.Count
        Ready         = @($readiness | Where-Object Status -eq 'Ready').Count
        NeedsWork     = @($readiness | Where-Object Status -eq 'NeedsWork').Count
        Blocked       = @($readiness | Where-Object Status -eq 'Blocked').Count
        Disabled      = @($readiness | Where-Object Status -eq 'Disabled').Count
        NotApplicable = @($readiness | Where-Object Status -eq 'NotApplicable').Count
        ConfigsWritten = $configs.Count
    }
    $summary
}
