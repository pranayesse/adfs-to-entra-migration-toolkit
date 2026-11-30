function ConvertTo-HtmlText {
    param([string]$Text)
    if ($null -eq $Text) { return '' }
    [System.Net.WebUtility]::HtmlEncode($Text)
}

function New-ReadinessHtmlReport {
    param([object[]]$Readiness, [string]$Title = 'ADFS to Entra ID readiness')

    $counts = @{}
    foreach ($s in 'Ready', 'NeedsWork', 'Blocked', 'Disabled', 'NotApplicable') {
        $counts[$s] = @($Readiness | Where-Object { $_.Status -eq $s }).Count
    }

    $rows = foreach ($r in ($Readiness | Sort-Object @{ Expression = { @('Blocked', 'NeedsWork', 'Ready', 'Disabled', 'NotApplicable').IndexOf($_.Status) } }, Name)) {
        $findings = @()
        foreach ($b in $r.Blockers) { $findings += "<li class='b'>$(ConvertTo-HtmlText $b)</li>" }
        foreach ($w in $r.Warnings) { $findings += "<li class='w'>$(ConvertTo-HtmlText $w)</li>" }
        foreach ($c in $r.Authorization.ConditionalAccess) { $findings += "<li class='c'>CA: $(ConvertTo-HtmlText $c)</li>" }
        $rules = foreach ($rule in $r.IssuanceRules) {
            "<span class='rule $($rule.EntraSupport)' title='$(ConvertTo-HtmlText ($rule.Notes -join ' '))'>$(ConvertTo-HtmlText $rule.Name) &middot; $($rule.Kind)</span>"
        }
        @"
<tr>
  <td><strong>$(ConvertTo-HtmlText $r.Name)</strong><div class='sub'>$(ConvertTo-HtmlText ($r.Identifiers -join ', '))</div></td>
  <td><span class='pill $($r.Status)'>$($r.Status)</span></td>
  <td class='num'>$($r.Score)</td>
  <td>$(ConvertTo-HtmlText $r.Protocol)</td>
  <td>$(ConvertTo-HtmlText $r.Authorization.Model)</td>
  <td>$($rules -join ' ')</td>
  <td><ul>$($findings -join '')</ul></td>
</tr>
"@
    }

    @"
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>$(ConvertTo-HtmlText $Title)</title>
<style>
:root{--bg:#fff;--fg:#1d2330;--mut:#5f6b7a;--line:#e3e7ee;--ok:#1a7f4b;--warn:#a96500;--bad:#b42318;--na:#6b7280}
@media (prefers-color-scheme:dark){:root{--bg:#14171c;--fg:#e6e9ef;--mut:#9aa4b2;--line:#2a2f38;--ok:#4cc38a;--warn:#f0a840;--bad:#f97066;--na:#9ca3af}}
body{margin:0;padding:24px 16px;background:var(--bg);color:var(--fg);font:14px/1.45 system-ui,Segoe UI,sans-serif}
h1{font-size:22px;margin:0 0 4px}.sub{color:var(--mut);font-size:12px;word-break:break-all}
.cards{display:flex;flex-wrap:wrap;gap:12px;margin:16px 0 24px}.card{border:1px solid var(--line);border-radius:8px;padding:10px 16px;min-width:110px}
.card b{display:block;font-size:24px}.wrap{overflow-x:auto}
table{border-collapse:collapse;width:100%;min-width:900px}th,td{border-bottom:1px solid var(--line);padding:8px;text-align:left;vertical-align:top}
th{font-size:12px;color:var(--mut);text-transform:uppercase;letter-spacing:.04em}.num{font-variant-numeric:tabular-nums;text-align:right}
.pill{border-radius:99px;padding:2px 10px;font-size:12px;font-weight:600;border:1px solid currentColor}
.Ready{color:var(--ok)}.NeedsWork{color:var(--warn)}.Blocked{color:var(--bad)}.Disabled,.NotApplicable{color:var(--na)}
.rule{display:inline-block;margin:2px 0;padding:1px 6px;border-radius:4px;font-size:12px;border:1px solid var(--line)}
.rule.Supported{color:var(--ok)}.rule.SupportedWithChanges{color:var(--warn)}.rule.Unsupported{color:var(--bad)}
ul{margin:0;padding-left:16px}li.b{color:var(--bad)}li.w{color:var(--fg)}li.c{color:var(--mut)}
</style></head><body>
<h1>$(ConvertTo-HtmlText $Title)</h1>
<div class="sub">Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm') &middot; $(@($Readiness).Count) relying parties</div>
<div class="cards">
<div class="card Ready"><b>$($counts.Ready)</b>Ready</div>
<div class="card NeedsWork"><b>$($counts.NeedsWork)</b>Needs work</div>
<div class="card Blocked"><b>$($counts.Blocked)</b>Blocked</div>
<div class="card Disabled"><b>$($counts.Disabled)</b>Disabled</div>
<div class="card NotApplicable"><b>$($counts.NotApplicable)</b>Microsoft platform</div>
</div>
<div class="wrap"><table>
<thead><tr><th>Relying party</th><th>Status</th><th>Score</th><th>Protocol</th><th>Access</th><th>Claim rules</th><th>Findings</th></tr></thead>
<tbody>
$($rows -join "`n")
</tbody></table></div>
</body></html>
"@
}
