function ConvertTo-HtmlSafe([string]$s) { if ($null -eq $s) { return '' }; return [System.Net.WebUtility]::HtmlEncode($s) }
function ConvertTo-HtmlTable($Data, [int]$Max = 500) {
    $arr = @($Data | Where-Object { $_ -ne $null }); if ($arr.Count -eq 0) { return '<p class="muted">No data.</p>' }
    $props = @($arr[0].PSObject.Properties.Name); $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('<div class="tw"><table><thead><tr>'); foreach ($p in $props) { [void]$sb.Append("<th>$(ConvertTo-HtmlSafe $p)</th>") }; [void]$sb.Append('</tr></thead><tbody>')
    foreach ($r in ($arr | Select-Object -First $Max)) { [void]$sb.Append('<tr>'); foreach ($p in $props) { $v = $r.$p; if ($v -is [array]) { $v = $v -join '; ' }; [void]$sb.Append("<td>$(ConvertTo-HtmlSafe ([string]$v))</td>") }; [void]$sb.Append('</tr>') }
    [void]$sb.Append('</tbody></table></div>'); if ($arr.Count -gt $Max) { [void]$sb.Append("<p class='muted'>Showing $Max of $($arr.Count) rows - see CSV/JSON in data folder.</p>") }
    $sb.ToString()
}
function New-ForensicsReport {
    param($Results, $Findings, [string]$Path, [bool]$IsAdmin, $Timeline, [int]$TimelineMax = 5000)
    $f = @($Findings); $hi = @($f | Where-Object Severity -eq 'High').Count; $me = @($f | Where-Object Severity -eq 'Medium').Count; $lo = @($f | Where-Object Severity -eq 'Low').Count
    $sevOrder = @{ High = 0; Medium = 1; Low = 2 }
    $cards = ($Results | ForEach-Object { $tot = 0; foreach ($v in $_.Counts.Values) { $tot += $v }; "<div class='card $(if ($_.Status -ne 'OK') { 'err' })'><b>$($_.Module)</b><span>$tot</span><small>$($_.Status) &middot; $($_.Seconds)s</small></div>" }) -join ''
    $frows = ($f | Sort-Object { $sevOrder[$_.Severity] }, Category | ForEach-Object { "<tr class='$($_.Severity)'><td>$($_.Severity)</td><td>$(ConvertTo-HtmlSafe $_.Category)</td><td>$(ConvertTo-HtmlSafe $_.Item)</td><td>$(ConvertTo-HtmlSafe $_.Reason)</td></tr>" }) -join ''
    $brMod = $Results | Where-Object { $_.Module -eq 'Browsers' } | Select-Object -First 1
    $brHtml = ''
    if ($brMod) {
        $bf = @($f | Where-Object { $_.Category -eq 'Browsers' })
        $bfRows = ($bf | Sort-Object { $sevOrder[$_.Severity] } | ForEach-Object { "<tr class='$($_.Severity)'><td>$($_.Severity)</td><td>$(ConvertTo-HtmlSafe $_.Item)</td><td>$(ConvertTo-HtmlSafe $_.Reason)</td></tr>" }) -join ''
        $order = @('Inventory', 'Extensions', 'Downloads', 'History', 'TypedURLs', 'Searches', 'Policies', 'Settings', 'Cookies', 'Logins', 'BHOs', 'IeExtensions', 'LegacyEdge', 'WebCache', 'TopSites', 'AutofillCounts', 'Profiles', 'RawCopies', 'Status')
        $keys = @($brMod.Data.Keys)
        $body = ''
        if ($brMod.Status -ne 'OK') { $body += "<p class='errtxt'>Error: $(ConvertTo-HtmlSafe $brMod.Error)</p>" }
        $priv = '<p class="muted">Privacy: cookie values, passwords, payment-card data and session tokens are <b>not</b> collected. Cookie and login tables are metadata only (domain/name/times; origin URL + username + created). Raw DB copies (if present), including IE/legacy Edge <code>WebCacheV01.dat</code> (ESE, not parsed on-host), may contain secrets or URLs with tokens &mdash; treat as sensitive evidence.</p>'
        foreach ($k in ($order + @($keys | Where-Object { $order -notcontains $_ }))) {
            if ($keys -notcontains $k) { continue }
            $body += "<details$(if ($k -in 'Inventory','Extensions','Downloads','History','TypedURLs','BHOs') { ' open' } else { '' })><summary>$(ConvertTo-HtmlSafe $k) ($($brMod.Counts[$k]))</summary>$(ConvertTo-HtmlTable $brMod.Data[$k])</details>"
        }
        $body += "<details open><summary>Browser findings ($($bf.Count))</summary>"
        if ($bf.Count -eq 0) { $body += '<p class="muted">No browser heuristic findings.</p>' }
        else { $body += "<div class='tw'><table><thead><tr><th>Severity</th><th>Item</th><th>Reason</th></tr></thead><tbody>$bfRows</tbody></table></div>" }
        $body += '</details>'
        $brHtml = "<h2>Browsers</h2>$priv<div class='cards'><div class='card'><b>Browsers</b><span>$(if ($brMod.Counts) { $tot=0; foreach ($v in $brMod.Counts.Values) { $tot += $v }; $tot } else { 0 })</span><small>$($brMod.Status) &middot; $($brMod.Seconds)s</small></div></div>$body"
    }
    $sections = foreach ($r in $Results) {
        if ($r.Module -eq 'Browsers') { continue }
        $inner = if ($r.Status -ne 'OK') { "<p class='errtxt'>Error: $(ConvertTo-HtmlSafe $r.Error)</p>" } else { '' }
        foreach ($k in ($r.Data.Keys | Sort-Object)) { $inner += "<details><summary>$(ConvertTo-HtmlSafe $k) ($($r.Counts[$k]))</summary>$(ConvertTo-HtmlTable $r.Data[$k])</details>" }
        "<details class='mod'><summary>$($r.Module) <small>[$($r.Status), $($r.Seconds)s]</small></summary>$inner</details>"
    }
    $tlHtml = ''
    if ($Timeline) {
        $tla = @($Timeline); $srcs = ($tla | Select-Object -ExpandProperty Source -Unique | Sort-Object | ForEach-Object { "<option>$(ConvertTo-HtmlSafe $_)</option>" }) -join ''
        $rows = ($tla | Select-Object -First $TimelineMax | ForEach-Object { "<tr data-s='$(ConvertTo-HtmlSafe $_.Source)'><td>$($_.Timestamp)</td><td>$(ConvertTo-HtmlSafe $_.Source)</td><td>$(ConvertTo-HtmlSafe $_.EventType)</td><td>$(ConvertTo-HtmlSafe $_.Description)</td><td>$(ConvertTo-HtmlSafe $_.Artifact)</td></tr>" }) -join ''
        $note = if ($tla.Count -gt $TimelineMax) { "<p class='muted'>Showing newest $TimelineMax of $($tla.Count) events - full timeline in timeline.csv.</p>" } else { '' }
        $tlHtml = "<h2>Timeline ($($tla.Count) events)</h2><details class='mod' open><summary>Timeline</summary><select id='tls' onchange='tlf()'><option value=''>All sources</option>$srcs</select> <input id='tlq' placeholder='Search timeline...' onkeyup='tlf()'>$note<div class='tw'><table id='tl'><thead><tr><th>Timestamp</th><th>Source</th><th>Event</th><th>Description</th><th>Artifact</th></tr></thead><tbody>$rows</tbody></table></div></details>"
    }
    $css = 'body{font-family:Segoe UI,Arial,sans-serif;margin:20px;background:#f4f6f8;color:#222}h1{margin:0}.muted{color:#777}.cards{display:flex;flex-wrap:wrap;gap:8px}.card{background:#fff;border-radius:6px;padding:8px 12px;min-width:120px;box-shadow:0 1px 3px #0002;display:flex;flex-direction:column}.card span{font-size:22px;color:#0b5394}.card.err{border-left:4px solid #c00}.sev{display:flex;gap:10px;margin:10px 0}.sev div{padding:10px 18px;border-radius:6px;color:#fff;font-size:18px}.h{background:#c0392b}.m{background:#e67e22}.l{background:#7f8c8d}table{border-collapse:collapse;width:100%;font-size:12px;background:#fff}th,td{border:1px solid #ddd;padding:3px 6px;text-align:left;vertical-align:top;word-break:break-word}th{background:#0b5394;color:#fff;position:sticky;top:0}.tw{max-height:500px;overflow:auto}tr.High td:first-child{background:#f5b7b1}tr.Medium td:first-child{background:#fad7a0}details{margin:4px 0}details.mod>summary{font-size:16px;font-weight:bold;background:#fff;padding:6px;cursor:pointer;border-radius:4px}details details{margin-left:16px}.errtxt{color:#c00}input,select{padding:4px;margin:4px 0}input{width:300px}'
    $js = "function tlf(){var s=document.getElementById('tls').value,q=document.getElementById('tlq').value.toLowerCase();document.querySelectorAll('#tl tbody tr').forEach(function(r){r.style.display=((!s||r.getAttribute('data-s')==s)&&r.innerText.toLowerCase().indexOf(q)>-1)?'':'none'})}function flt(v){v=v.toLowerCase();document.querySelectorAll('#fnd tbody tr').forEach(function(r){r.style.display=r.innerText.toLowerCase().indexOf(v)>-1?'':'none'})}"
    $html = @"
<!DOCTYPE html><html><head><meta charset="utf-8"><title>WinForensics - $env:COMPUTERNAME</title><style>$css</style><script>$js</script></head><body>
<h1>WinForensics Live Triage Report</h1>
<p class="muted">Host: <b>$env:COMPUTERNAME</b> &middot; User: $env:USERDOMAIN\$env:USERNAME &middot; Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz') &middot; Admin: $IsAdmin &middot; PowerShell $($PSVersionTable.PSVersion)</p>
$(if (-not $IsAdmin) { '<p class="errtxt"><b>Warning:</b> collected without Administrator rights - results are incomplete.</p>' })
<h2>Summary</h2><div class="cards">$cards</div>
<h2>Suspicious findings ($($f.Count))</h2>
<div class="sev"><div class="h">High: $hi</div><div class="m">Medium: $me</div><div class="l">Low: $lo</div></div>
<p class="muted">Heuristic indicators only - each requires analyst verification.</p>
<input placeholder="Filter findings..." onkeyup="flt(this.value)">
<table id="fnd"><thead><tr><th>Severity</th><th>Category</th><th>Item</th><th>Reason</th></tr></thead><tbody>$frows</tbody></table>
$tlHtml
$brHtml
<h2>Collector details</h2>$($sections -join "`n")
</body></html>
"@
    Set-Content -Path $Path -Value $html -Encoding UTF8
}
