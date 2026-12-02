<#
.SYNOPSIS
  WinForensics - read-only live triage collector for Windows 11 (Windows PowerShell 5.1 / PowerShell 7).
.DESCRIPTION
  Interactive/USB mode: output next to the script (.\Output\<HOST>_<ts>), progress bar, HTML report.
  CrowdStrike Falcon RTR mode (-RTR, or auto when running as SYSTEM non-interactively):
  no progress/colours, output to C:\Windows\Temp\WinForensics\<HOST>_<ts>, results zipped,
  compact summary + zip path printed to stdout. Supports -Stage / -Resume / -Detach to fit RTR timeouts.
  See README.md and docs\RTR.md.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\Invoke-WinForensics.ps1 -Timeline
.EXAMPLE
  runscript -CloudFile="WinForensics" -CommandLine="-Stage Stage1" -Timeout=540
#>
[CmdletBinding()]
param(
    [string]$OutputPath,
    [string[]]$Modules,
    [ValidateSet('All', 'Memory', 'Stage1', 'Stage2', 'Stage3')][string]$Stage = 'All',
    [switch]$SkipEventLogs,
    [switch]$Quick,
    [switch]$CaptureMemory,
    [string[]]$ProcessDumps,
    [string]$ToolsPath,
    [switch]$Timeline,
    [switch]$RTR,
    [switch]$Resume,
    [string]$ResumeFolder,
    [switch]$LoadUserHives,
    [switch]$Detach,
    [switch]$Zip,
    [switch]$NoZip,
    [switch]$Cleanup,
    [switch]$NoBrowserData,
    [switch]$SkipBrowserHistory,
    [switch]$BrowserRawCopy,
    [int]$BrowserDays = 30
)
Set-StrictMode -Off
$ErrorActionPreference = 'Continue'
$WFVersion = '1.5.0'
$WF_Inlined = $false

#region WF-MODULES (inlined by build\Build-RTRScript.ps1 on 2026-11-12 21:35 UTC)
$WF_Inlined = $true
# ===== module: _Common.ps1 =====
# Shared helpers (read-only)
function Export-Dataset {
    param([string]$Name, $Data, [string]$Dir)
    $arr = @($Data | Where-Object { $_ -ne $null })
    $safe = $Name -replace '[^\w\-]', '_'
    if ($arr.Count -gt 0) {
        $arr | Export-Csv -Path (Join-Path $Dir "$safe.csv") -NoTypeInformation -Encoding UTF8
        ConvertTo-Json -InputObject $arr -Depth 4 | Set-Content -Path (Join-Path $Dir "$safe.json") -Encoding UTF8
    }
}
function Get-SigInfo {
    param([string]$Path)
    $r = [ordered]@{ SigStatus = ''; Signer = ''; SHA256 = '' }
    if ($Path -and (Test-Path -LiteralPath $Path -PathType Leaf -ErrorAction SilentlyContinue)) {
        try { $s = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop; $r.SigStatus = [string]$s.Status; if ($s.SignerCertificate) { $r.Signer = $s.SignerCertificate.Subject } } catch {}
        try { $r.SHA256 = (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash } catch {}
    }
    [pscustomobject]$r
}
# Extract an executable path from a command line / ImagePath
function Resolve-BinaryPath {
    param([string]$Cmd)
    if (-not $Cmd) { return $null }
    $c = [Environment]::ExpandEnvironmentVariables($Cmd.Trim())
    $c = $c -replace '^\\\?\?\\', '' -replace '^\\SystemRoot\\', "$env:SystemRoot\" -replace '^(?i)system32\\', "$env:SystemRoot\System32\"
    if ($c -match '^"([^"]+)"') { return $Matches[1] }
    if ($c -match '^(.+?\.(exe|dll|sys|com|bat|cmd|ps1|scr))(\s|,|$)') { return $Matches[1] }
    return ($c -split '\s')[0]
}
function Test-SuspiciousPath {
    param([string]$Path)
    if (-not $Path) { return $false }
    return ($Path -match '(?i)\\(Temp|AppData\\Local\\Temp|Downloads|Public|ProgramData\\[^\\]+\.exe|Users\\[^\\]+\\AppData\\Roaming)\\' -or $Path -match '(?i)\\Windows\\Tasks\\|\\Perflogs\\|\$Recycle')
}
function Test-LOLBinCmd {
    param([string]$Cmd)
    return ($Cmd -match '(?i)(powershell|pwsh).*(-enc|-e\s|-w\s+hidden|iex|downloadstring|frombase64)|mshta|rundll32.*(javascript|http)|regsvr32.*(/i:http|scrobj)|certutil.*(-urlcache|-decode)|bitsadmin|wscript|cscript.*\.(js|vbs)')
}
function Get-RegValues {
    param([string]$Key)
    $out = @()
    if (Test-Path -LiteralPath $Key) {
        $p = Get-ItemProperty -LiteralPath $Key -ErrorAction SilentlyContinue
        if ($p) { foreach ($n in $p.PSObject.Properties) { if ($n.Name -notmatch '^PS(Path|ParentPath|ChildName|Drive|Provider)$') { $out += [pscustomobject]@{ Key = $Key; Name = $n.Name; Value = [string]$n.Value } } } }
    }
    $out
}

# ---- User registry hives (SYSTEM/RTR context: HKCU is SYSTEM's own hive) ----
function Get-ProfileMap {
    $m = @{}
    foreach ($k in @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -ErrorAction SilentlyContinue)) {
        $p = (Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue).ProfileImagePath
        if ($p) { $m[$k.PSChildName] = [Environment]::ExpandEnvironmentVariables($p) }
    }
    $m
}
function Get-UserHiveRoots {
    $map = Get-ProfileMap; $out = @()
    foreach ($h in @(Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue)) {
        $n = $h.PSChildName
        if ($n -match '^S-1-5-21-[\d-]+$') { $out += [pscustomobject]@{ SID = $n; User = $(if ($map[$n]) { Split-Path $map[$n] -Leaf } else { $n }); Root = "Registry::HKEY_USERS\$n"; Source = 'LoggedOn' } }
    }
    foreach ($x in @($Global:WF.UserHives)) { if ($x) { $out += $x } }
    if (-not $out) { $out += [pscustomobject]@{ SID = ''; User = $env:USERNAME; Root = 'HKCU:'; Source = 'HKCU' } }
    $out
}
# Loads a COPY of NTUSER.DAT of logged-off users (original file never opened for write) under HKU\WF_<sid>.
function Mount-OfflineUserHives {
    param([string]$WorkDir)
    $loaded = @(Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | ForEach-Object { $_.PSChildName })
    $map = Get-ProfileMap
    New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null
    foreach ($sid in @($map.Keys)) {
        if ($sid -notmatch '^S-1-5-21-[\d-]+$' -or $loaded -contains $sid) { continue }
        $src = Join-Path $map[$sid] 'NTUSER.DAT'
        if (-not (Test-Path -LiteralPath $src)) { continue }
        $key = 'WF_' + ($sid -replace '-', '_'); $copy = Join-Path $WorkDir "$key.dat"
        try {
            Copy-Item -LiteralPath $src -Destination $copy -Force -ErrorAction Stop
            foreach ($l in 'LOG1', 'LOG2') { if (Test-Path -LiteralPath "$src.$l") { Copy-Item -LiteralPath "$src.$l" -Destination "$copy.$l" -Force -ErrorAction SilentlyContinue } }
            $o = & reg.exe load "HKU\$key" "$copy" 2>&1
            if ($LASTEXITCODE -eq 0) {
                $Global:WF.UserHives += [pscustomobject]@{ SID = $sid; User = (Split-Path $map[$sid] -Leaf); Root = "Registry::HKEY_USERS\$key"; Source = 'OfflineCopy'; Key = $key; Copy = $copy }
                Write-Log "Loaded copy of $src as HKU\$key"
            } else { Write-Log "reg load failed for $sid : $o" }
        } catch { Write-Log "Hive copy failed for $sid : $($_.Exception.Message)" }
    }
}
function Dismount-OfflineUserHives {
    foreach ($h in @($Global:WF.UserHives)) {
        if (-not $h.Key) { continue }
        $ok = $false
        for ($t = 0; $t -lt 5 -and -not $ok; $t++) {
            [gc]::Collect(); [gc]::WaitForPendingFinalizers()
            & reg.exe unload "HKU\$($h.Key)" 2>&1 | Out-Null
            if ($LASTEXITCODE -eq 0) { $ok = $true } else { Start-Sleep -Seconds 1 }
        }
        if ($ok) { Get-ChildItem -Path "$($h.Copy)*" -Force -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue; Write-Log "Unloaded HKU\$($h.Key)" }
        else { Write-Log "WARNING could not unload HKU\$($h.Key) - run with -Cleanup" }
    }
    $Global:WF.UserHives = @()
}
function Write-Status([string]$Message, [string]$Color = 'Gray') {
    if ($Global:WF -and $Global:WF.IsRTR) { [Console]::Out.WriteLine($Message) } else { Write-Host $Message -ForegroundColor $Color }
}
# ===== module: _Report.ps1 =====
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
# ===== module: _Timeline.ps1 =====
function ConvertTo-TLDate($v) {
    if ($null -eq $v -or "$v" -eq '') { return $null }
    if ($v -is [datetime]) { return $v }
    $s = "$v"
    if ($s -match '^\d{8}$') { try { return [datetime]::ParseExact($s, 'yyyyMMdd', [Globalization.CultureInfo]::InvariantCulture) } catch { return $null } }
    if ($s -match '^/Date\((\d+)') { return ([datetime]'1970-01-01').AddMilliseconds([int64]$Matches[1]).ToLocalTime() }
    $d = [datetime]::MinValue
    if ([datetime]::TryParse($s, [ref]$d)) { return $d }
    return $null
}
function New-TimelineEvents {
    param($Results)
    $tl = New-Object System.Collections.ArrayList
    function Add-TL($t, $src, $type, $desc, $path) { $d = ConvertTo-TLDate $t; if ($d -and $d.Year -gt 1980) { [void]$tl.Add([pscustomobject]@{ Timestamp = $d.ToString('yyyy-MM-dd HH:mm:ss'); Source = $src; EventType = $type; Description = $desc; Artifact = $path }) } }
    $D = @{}; foreach ($r in $Results) { $D[$r.Module] = $r.Data }
    $ev = $D['EventLogs']
    if ($ev) {
        foreach ($e in @($ev.Logon4624)) { Add-TL $e.TimeCreated 'EventLog' 'Logon (4624)' "$($e.TargetDomainName)\$($e.TargetUserName) type $($e.LogonType) from $($e.IpAddress)" 'Security.evtx' }
        foreach ($e in @($ev.FailedLogon4625)) { Add-TL $e.TimeCreated 'EventLog' 'Failed logon (4625)' "$($e.TargetUserName) from $($e.IpAddress)" 'Security.evtx' }
        foreach ($e in @($ev.ProcessCreate4688)) { Add-TL $e.TimeCreated 'EventLog' 'Process create (4688)' "$($e.NewProcessName) $($e.CommandLine)" 'Security.evtx' }
        foreach ($e in @($ev.UserCreated4720)) { Add-TL $e.TimeCreated 'EventLog' 'User created (4720)' "$($e.TargetUserName) by $($e.SubjectUserName)" 'Security.evtx' }
        foreach ($e in @($ev.LogCleared1102)) { Add-TL $e.TimeCreated 'EventLog' 'Security log cleared (1102)' "$($e.SubjectUserName)" 'Security.evtx' }
        foreach ($e in @($ev.LogCleared104)) { Add-TL $e.TimeCreated 'EventLog' 'Log cleared (104)' '' 'System.evtx' }
        foreach ($e in @($ev.ServiceInstall7045)) { Add-TL $e.TimeCreated 'EventLog' 'Service installed (7045)' "$($e.ServiceName): $($e.ImagePath)" 'System.evtx' }
        foreach ($e in @($ev.PSScriptBlock4104)) { $t = "$($e.ScriptBlockText)"; Add-TL $e.TimeCreated 'EventLog' 'PS ScriptBlock (4104)' $t.Substring(0, [Math]::Min(200, $t.Length)) $e.Path }
    }
    if ($D['Prefetch']) { foreach ($p in @($D['Prefetch'].Prefetch)) { Add-TL $p.CreationTime 'Prefetch' 'First run (pf created)' $p.Executable $p.Name; Add-TL $p.LastWriteTime 'Prefetch' 'Last run (pf modified)' $p.Executable $p.Name } }
    if ($D['RecentFiles']) {
        foreach ($r in @($D['RecentFiles'].RecentLnk)) { Add-TL $r.Accessed 'RecentFiles' 'File opened (LNK)' "$($r.User): $($r.Target)" $r.Link }
        foreach ($r in @($D['RecentFiles'].RecentDownloadsDesktop)) { Add-TL $r.Modified 'RecentFiles' "File written ($($r.Folder))" "$($r.User): $($r.File) $($r.ZoneId)" $r.File }
    }
    if ($D['ScheduledTasks']) { foreach ($t in @($D['ScheduledTasks'].Tasks)) { $n = "$($t.TaskPath)$($t.TaskName)"; Add-TL $t.RegistrationDate 'ScheduledTask' 'Task registered' "$n -> $($t.Actions)" $n; Add-TL $t.LastRun 'ScheduledTask' 'Task last run' "$n result $($t.LastResult)" $n } }
    if ($D['USBHistory']) { foreach ($u in @($D['USBHistory'].USBSTOR)) { Add-TL $u.FirstInstall 'USB' 'USB first connected' "$($u.FriendlyName) SN $($u.Serial)" 'SYSTEM\Enum\USBSTOR'; Add-TL $u.LastArrival 'USB' 'USB last connected' "$($u.FriendlyName) SN $($u.Serial)" 'SYSTEM\Enum\USBSTOR' } }
    if ($D['Applications']) { foreach ($a in @($D['Applications'].Installed)) { Add-TL $a.InstallDate 'Application' 'App installed' "$($a.Name) $($a.Version) ($($a.Publisher))" $a.InstallLocation } }
    if ($D['Users']) {
        foreach ($u in @($D['Users'].LocalUsers)) { Add-TL $u.LastLogon 'Users' 'Last logon' $u.Name $u.SID; Add-TL $u.PasswordLastSet 'Users' 'Password set' $u.Name $u.SID }
        foreach ($s in @($D['Users'].LogonSessions)) { Add-TL $s.StartTime 'Users' "Logon session (type $($s.LogonType))" $s.Account $s.LogonId }
        foreach ($p in @($D['Users'].Profiles)) { Add-TL $p.LastUseTime 'Users' 'Profile last used' $p.LocalPath $p.SID }
    }
    if ($D['StartupFolders']) { foreach ($s in @($D['StartupFolders'].Items)) { Add-TL $s.Created 'StartupFolder' 'Startup item created' "$($s.File) -> $($s.Target)" (Join-Path $s.Folder $s.File); Add-TL $s.Modified 'StartupFolder' 'Startup item modified' $s.File (Join-Path $s.Folder $s.File) } }
    if ($D['SystemInfo']) { $si = $D['SystemInfo'].Summary; Add-TL $si.InstallDate 'System' 'OS installed' $si.OS ''; Add-TL $si.LastBoot 'System' 'Last boot' '' ''; foreach ($h in @($D['SystemInfo'].HotFixes)) { Add-TL $h.InstalledOn 'System' 'Hotfix installed' $h.HotFixID '' } }
    if ($D['Browsers']) {
        $bd = $D['Browsers']
        foreach ($h in @($bd.History)) { Add-TL $h.VisitTime 'Browser' 'Visit' "$($h.User) $($h.Browser)/$($h.Profile): $($h.Url)" $h.Url }
        foreach ($d in @($bd.Downloads)) { Add-TL $d.StartTime 'Browser' 'Download' "$($d.User) $($d.Browser)/$($d.Profile): $($d.TargetPath) from $($d.TabUrl)" $d.TargetPath }
        foreach ($e in @($bd.Extensions)) { Add-TL $e.InstallTime 'Browser' 'Extension installed' "$($e.User) $($e.Browser)/$($e.Profile): $($e.Name) ($($e.Id)) v$($e.Version)" $e.Id }
        foreach ($t in @($bd.TypedURLs)) { Add-TL $t.TypedTime 'Browser' 'Typed URL (IE)' "$($t.User): $($t.Url)" $t.Url }
    }
    @($tl | Sort-Object Timestamp -Descending)
}
# ===== module: Applications.ps1 =====
function Invoke-CollectorApplications {
    $keys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')
    foreach ($h in Get-UserHiveRoots) { $keys += "$($h.Root)\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*" }
    $apps = foreach ($k in $keys) { Get-ItemProperty $k -ErrorAction SilentlyContinue | Where-Object DisplayName | ForEach-Object {
        [pscustomobject]@{ Name = $_.DisplayName; Version = $_.DisplayVersion; Publisher = $_.Publisher; InstallDate = $_.InstallDate; InstallLocation = $_.InstallLocation; UninstallString = $_.UninstallString; Hive = $(if ($k -match '^HKLM') { 'HKLM' + $(if ($k -match 'WOW6432') { '-x86' } else { '' }) } else { ($k -split '\\SOFTWARE')[0] -replace '^Registry::', '' }) } } }
    $recent = (Get-Date).AddDays(-14).ToString('yyyyMMdd')
    foreach ($a in $apps) {
        if ($a.InstallDate -and $a.InstallDate -ge $recent) { Add-Finding Low 'Applications' $a.Name "Installed recently ($($a.InstallDate))" }
        if ($a.Name -match '(?i)anydesk|teamviewer|screenconnect|atera|splashtop|rustdesk|ngrok|mimikatz|psexec|netcat|nmap') { Add-Finding Medium 'Applications' $a.Name 'Remote-access / dual-use tool installed' }
    }
    $appx = @()
    try { $param = @{ ErrorAction = 'Stop' }; if ($Global:WF.IsAdmin) { $param.AllUsers = $true }
        $appx = Get-AppxPackage @param | Select-Object Name, Version, Publisher, Architecture, InstallLocation, SignatureKind, IsFramework, NonRemovable
        foreach ($x in $appx | Where-Object { $_.SignatureKind -in 'Developer','None' }) { Add-Finding Medium 'Applications' $x.Name "Appx signature kind: $($x.SignatureKind) (sideloaded)" }
    } catch {}
    @{ Installed = $apps; Appx = $appx }
}
# ===== module: BitLocker.ps1 =====
function Invoke-CollectorBitLocker {
    $vol = @()
    try { $vol = Get-BitLockerVolume -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ Mount = $_.MountPoint; VolumeType = [string]$_.VolumeType; Protection = [string]$_.ProtectionStatus; Status = [string]$_.VolumeStatus; Method = [string]$_.EncryptionMethod; Percent = $_.EncryptionPercentage; Protectors = (($_.KeyProtector | ForEach-Object { [string]$_.KeyProtectorType }) -join ',') } } }
    catch { $vol = Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ Mount = $_.DriveLetter; Protection = $_.ProtectionStatus; Status = $_.ConversionStatus } } }
    foreach ($v in $vol | Where-Object { $_.VolumeType -eq 'OperatingSystem' -and $_.Protection -ne 'On' }) { Add-Finding Medium 'BitLocker' $v.Mount 'OS volume not BitLocker-protected' }
    @{ Volumes = $vol }
}
# ===== module: Browsers.ps1 =====
# Browsers.ps1 - read-only Chromium-family + Firefox collector (Windows PowerShell 5.1 / 7)
# Privacy: never collects cookie values, passwords, payment card data, or session tokens.

function Write-BrowserLog([string]$Message) {
    if (Get-Command Write-Log -ErrorAction SilentlyContinue) { Write-Log $Message }
    else { Write-Verbose $Message }
}


function Join-BrowserPath([string]$Base, [string]$Rel) {
    if ([string]::IsNullOrEmpty($Rel)) { return $Base }
    $p = $Base
    foreach ($x in @($Rel -split '[\\/]+' | Where-Object { $_ -and $_ -ne '.' })) { $p = Join-Path $p $x }
    return $p
}

function Get-BrowserUsersRoot {
    if ($Global:WF -and $Global:WF.UsersRoot) { return [string]$Global:WF.UsersRoot }
    $drive = $env:SystemDrive
    if ($drive) { return (Join-Path $drive 'Users') }
    return 'C:\Users'
}

function Get-BrowserCaseDir {
    if ($Global:WF -and $Global:WF.OutDir) { return [string]$Global:WF.OutDir }
    return (Join-Path ([IO.Path]::GetTempPath()) 'WinForensics-browsers')
}

function Get-BrowserToolsDir {
    if ($Global:WF -and $Global:WF.ToolsPath) { return [string]$Global:WF.ToolsPath }
    $root = $null
    if ($PSScriptRoot) { $root = Split-Path -Parent $PSScriptRoot }
    if ($root) { return (Join-Path $root 'tools') }
    return $null
}

function Get-BrowserDays {
    $d = 30
    if ($Global:WF -and $Global:WF.BrowserDays -and [int]$Global:WF.BrowserDays -gt 0) { $d = [int]$Global:WF.BrowserDays }
    return $d
}

function Get-BrowserHistoryLimit {
    if ($Global:WF -and $Global:WF.Quick) { return 500 }
    return 5000
}

# ---- time conversions -------------------------------------------------------
function ConvertFrom-WebKitTime {
    param($Value)
    if ($null -eq $Value -or "$Value" -eq '' -or "$Value" -eq '0') { return $null }
    try {
        $us = [int64]$Value
        if ($us -le 0) { return $null }
        # Chromium/WebKit: microseconds since 1601-01-01 UTC; FileTime is 100-ns ticks
        return [DateTime]::FromFileTimeUtc($us * 10).ToLocalTime()
    } catch { return $null }
}
function ConvertFrom-PRTime {
    param($Value)
    if ($null -eq $Value -or "$Value" -eq '' -or "$Value" -eq '0') { return $null }
    try {
        $us = [int64]$Value
        if ($us -le 0) { return $null }
        # Firefox PRTime: microseconds since 1970-01-01 UTC
        return [DateTimeOffset]::FromUnixTimeMilliseconds([int64][Math]::Floor($us / 1000.0)).LocalDateTime
    } catch { return $null }
}
function ConvertFrom-UnixSeconds {
    param($Value)
    if ($null -eq $Value -or "$Value" -eq '' -or "$Value" -eq '0') { return $null }
    try {
        $s = [int64]$Value
        if ($s -le 0) { return $null }
        return [DateTimeOffset]::FromUnixTimeSeconds($s).LocalDateTime
    } catch { return $null }
}
function ConvertFrom-FileTimeValue {
    param($Value)
    if ($null -eq $Value) { return $null }
    try {
        $ft = [int64]0
        if ($Value -is [byte[]] -and $Value.Length -ge 8) { $ft = [BitConverter]::ToInt64($Value, 0) }
        elseif ($Value -is [int64] -or $Value -is [long] -or $Value -is [uint64] -or $Value -is [int32] -or $Value -is [int]) { $ft = [int64]$Value }
        elseif ("$Value" -match '^\d+$') { $ft = [int64]$Value }
        else { return $null }
        if ($ft -le 0) { return $null }
        return [DateTime]::FromFileTimeUtc($ft)
    } catch { return $null }
}
function Get-WebKitCutoff([int]$Days) {
    $epoch = [DateTime]::new(1601, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)
    return [int64](([DateTime]::UtcNow.AddDays(-$Days) - $epoch).Ticks / 10)
}
function Get-PRTimeCutoff([int]$Days) {
    $epoch = [DateTime]::new(1970, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)
    return [int64](([DateTime]::UtcNow.AddDays(-$Days) - $epoch).Ticks / 10)
}

# ---- locked-file copy (never opens originals for write) ---------------------
function Copy-LockedFile {
    param([string]$Source, [string]$Dest)
    if (-not (Test-Path -LiteralPath $Source)) { return $false }
    $dir = Split-Path -Parent $Dest
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    try {
        Copy-Item -LiteralPath $Source -Destination $Dest -Force -ErrorAction Stop
        return $true
    } catch {
        $in = $null; $out = $null
        try {
            $in = [IO.File]::Open($Source, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
            $out = [IO.File]::Create($Dest)
            $in.CopyTo($out)
            return $true
        } catch {
            Write-BrowserLog "Copy-LockedFile failed for $Source : $($_.Exception.Message)"
            return $false
        } finally {
            if ($out) { $out.Dispose() }
            if ($in) { $in.Dispose() }
        }
    }
}

function Copy-SqliteSidecar {
    param([string]$SourceDb, [string]$DestDb)
    $ok = Copy-LockedFile $SourceDb $DestDb
    if (-not $ok) { return $false }
    foreach ($s in @('-wal', '-journal', '-shm')) {
        $src = $SourceDb + $s
        if (Test-Path -LiteralPath $src) { [void](Copy-LockedFile $src ($DestDb + $s)) }
    }
    return $true
}

function Get-FileSha256Safe([string]$Path) {
    if (-not $Path -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) { return '' }
    try { return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash } catch { return '' }
}

# ---- SQLite engine detection ------------------------------------------------
function Get-SqliteEngine {
    $tools = Get-BrowserToolsDir
    $candidates = @()
    if ($tools -and (Test-Path -LiteralPath $tools)) {
        $candidates += @(Get-ChildItem -Path $tools -Recurse -File -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -match '^(sqlite3\.exe|sqlite3)$' } |
            Sort-Object { if ($_.Name -eq 'sqlite3.exe') { 0 } else { 1 } }, FullName)
    }
    foreach ($c in $candidates) {
        return [pscustomobject]@{ Kind = 'sqlite3'; Path = $c.FullName }
    }
    $cmd = Get-Command sqlite3.exe -ErrorAction SilentlyContinue
    if (-not $cmd) { $cmd = Get-Command sqlite3 -ErrorAction SilentlyContinue }
    if ($cmd) { return [pscustomobject]@{ Kind = 'sqlite3'; Path = $cmd.Source } }
    if (Get-Module -ListAvailable -Name PSSQLite -ErrorAction SilentlyContinue) {
        try { Import-Module PSSQLite -ErrorAction Stop; return [pscustomobject]@{ Kind = 'PSSQLite'; Path = 'PSSQLite' } } catch {}
    }
    $dlls = @()
    if ($tools -and (Test-Path -LiteralPath $tools)) {
        $dlls += @(Get-ChildItem -Path $tools -Recurse -Filter 'System.Data.SQLite.dll' -File -ErrorAction SilentlyContinue)
    }
    foreach ($d in $dlls) {
        try { Add-Type -Path $d.FullName -ErrorAction Stop; return [pscustomobject]@{ Kind = 'System.Data.SQLite'; Path = $d.FullName } } catch {}
    }
    foreach ($asm in [AppDomain]::CurrentDomain.GetAssemblies()) {
        if ($asm.GetName().Name -eq 'System.Data.SQLite') {
            return [pscustomobject]@{ Kind = 'System.Data.SQLite'; Path = $asm.Location }
        }
    }
    return $null
}

function Invoke-WFSqliteQuery {
    param([string]$Database, [string]$Query, $Engine)
    if (-not $Engine -or -not (Test-Path -LiteralPath $Database)) { return @() }
    try {
        if ($Engine.Kind -eq 'sqlite3') {
            $out = & $Engine.Path -header -csv $Database $Query 2>&1
            if ($LASTEXITCODE -ne 0) {
                Write-BrowserLog "sqlite3 error on $Database : $out"
                return @()
            }
            $text = ($out | ForEach-Object { "$_" }) -join "`n"
            if (-not $text -or $text -notmatch '\S') { return @() }
            return @(ConvertFrom-Csv -InputObject $text)
        }
        if ($Engine.Kind -eq 'PSSQLite') {
            return @(Invoke-SqliteQuery -DataSource $Database -Query $Query -ErrorAction Stop)
        }
        if ($Engine.Kind -eq 'System.Data.SQLite') {
            $cs = "Data Source=$Database;Version=3;Read Only=True;FailIfMissing=True;"
            $conn = New-Object System.Data.SQLite.SQLiteConnection $cs
            $conn.Open()
            try {
                $cmd = $conn.CreateCommand(); $cmd.CommandText = $Query
                $da = New-Object System.Data.SQLite.SQLiteDataAdapter $cmd
                $dt = New-Object System.Data.DataTable
                [void]$da.Fill($dt)
                $rows = @()
                foreach ($r in $dt.Rows) {
                    $h = [ordered]@{}
                    foreach ($c in $dt.Columns) { $h[$c.ColumnName] = $r[$c] }
                    $rows += [pscustomobject]$h
                }
                return $rows
            } finally { $conn.Close(); $conn.Dispose() }
        }
    } catch {
        Write-BrowserLog "SQLite query failed ($($Engine.Kind) $Database): $($_.Exception.Message)"
    }
    return @()
}

# ---- URL / path heuristics --------------------------------------------------
function Get-UrlHost([string]$Url) {
    if (-not $Url) { return '' }
    try { return ([Uri]$Url).Host } catch {
        if ($Url -match '^[a-zA-Z][a-zA-Z0-9+.-]*://([^/]+)') { return $Matches[1] }
        return ''
    }
}
function Test-IpHost([string]$HostName) {
    if (-not $HostName) { return $false }
    $h = $HostName.Trim().Trim('[', ']')
    return [bool]($h -match '^\d{1,3}(\.\d{1,3}){3}$' -or ($h -match ':' -and $h -match '^[0-9A-Fa-f:]+$'))
}
function Test-PasteOrTunnelUrl([string]$Url) {
    if (-not $Url) { return $false }
    return [bool]($Url -match '(?i)(pastebin\.com|paste\.ee|hastebin\.|ghostbin\.|dpaste\.|rentry\.co|paste\.mozilla\.org|cdn\.discordapp\.com|media\.discordapp\.net|discord\.com/attachments|ngrok\.(io|app)|trycloudflare\.com|loca\.lt|localtunnel\.me|serveo\.net|transfer\.sh|gofile\.io|mega\.nz|mediafire\.com|wetransfer\.com|\bwe\.tl\b|anonfiles\.|filebin\.net)')
}
function Test-RiskyDownloadName([string]$Path, [bool]$IncludeJs) {
    if (-not $Path) { return $false }
    if ($Path -match '(?i)\.(exe|dll|ps1|bat|cmd|vbs|vbe|hta|msi|iso|lnk|scr|com)$') { return $true }
    if ($Path -match '(?i)\.(zip|7z|rar)$') { return $true }
    if ($IncludeJs -and $Path -match '(?i)\.js$') { return $true }
    return $false
}
function Test-OfficialStoreUrl([string]$Url) {
    if (-not $Url) { return $false }
    return [bool]($Url -match '(?i)(clients2\.google\.com/service/update2/crx|edge\.microsoft\.com/extensionwebstorebase|edge\.microsoft\.com/addons|addons\.mozilla\.org|extensionbox\.brave\.com)')
}

function Add-BrowserFinding {
    param([ValidateSet('High', 'Medium', 'Low')][string]$Severity, [string]$Item, [string]$Reason)
    $row = [pscustomobject]@{ Severity = $Severity; Category = 'Browsers'; Item = $Item; Reason = $Reason }
    if (Get-Command Add-Finding -ErrorAction SilentlyContinue) {
        Add-Finding $Severity 'Browsers' $Item $Reason
    } elseif ($null -ne $Global:WF -and $null -ne $Global:WF.Findings) {
        [void]$Global:WF.Findings.Add($row)
    }
}

# ---- inventory helpers ------------------------------------------------------
function Get-ExeVersion([string]$Path) {
    if ($Path -and (Test-Path -LiteralPath $Path -PathType Leaf)) {
        try { return [string](Get-Item -LiteralPath $Path).VersionInfo.ProductVersion } catch { return '' }
    }
    return ''
}

function Get-UserHomeDirs {
    $root = Get-BrowserUsersRoot
    $skip = @('Public', 'Default', 'Default User', 'All Users', 'All Users.WINDOWS', 'desktop.ini')
    if (-not (Test-Path -LiteralPath $root)) { return @() }
    @(Get-ChildItem -LiteralPath $root -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $skip -notcontains $_.Name -and $_.Name -notmatch '^(Default App Pool|WDAGUtilityAccount)$' })
}

function Get-DefaultBrowserForRoot([string]$HiveRoot, [string]$User) {
    $p = $null; $prog = $null
    $p = ($HiveRoot.TrimEnd('\') + '\Software\Microsoft\Windows\Shell\Associations\UrlAssociations\http\UserChoice')
    try { if ($p -and (Test-Path -LiteralPath $p -ErrorAction SilentlyContinue)) { $prog = (Get-ItemProperty -LiteralPath $p -ErrorAction SilentlyContinue).ProgId } } catch {}
    $name = ''
    if ($prog) {
        if ($prog -match '(?i)^Chrome') { $name = 'Chrome' }
        elseif ($prog -match '(?i)^MSEdge') { $name = 'Edge' }
        elseif ($prog -match '(?i)^Brave') { $name = 'Brave' }
        elseif ($prog -match '(?i)^OperaGX') { $name = 'Opera GX' }
        elseif ($prog -match '(?i)^Opera') { $name = 'Opera' }
        elseif ($prog -match '(?i)^Firefox') { $name = 'Firefox' }
        elseif ($prog -match '(?i)^Vivaldi') { $name = 'Vivaldi' }
        elseif ($prog -match '(?i)^IE\.' -or $prog -match '(?i)^InternetExplorer' -or $prog -match '(?i)^HTMLFILE$') { $name = 'Internet Explorer' }
        elseif ($prog -match '(?i)Microsoft\.MicrosoftEdge' -or $prog -match '(?i)AppX.*Edge') { $name = 'Legacy Edge' }
        else { $name = $prog }
    }
    [pscustomobject]@{ User = $User; Hive = $HiveRoot; ProgId = [string]$prog; Browser = $name }
}

# Official / common install locations (read-only existence + version)
function Get-InstalledBrowserBins {
    $pf = @()
    if (${env:ProgramFiles}) { $pf += ${env:ProgramFiles} }
    if (${env:ProgramFiles(x86)}) { $pf += ${env:ProgramFiles(x86)} }
    $localApp = $null
    $map = @(
        @{ Browser = 'Chrome'; Rel = 'Google\Chrome\Application\chrome.exe' },
        @{ Browser = 'Edge'; Rel = 'Microsoft\Edge\Application\msedge.exe' },
        @{ Browser = 'Brave'; Rel = 'BraveSoftware\Brave-Browser\Application\brave.exe' },
        @{ Browser = 'Vivaldi'; Rel = 'Vivaldi\Application\vivaldi.exe' },
        @{ Browser = 'Opera'; Rel = 'Opera\opera.exe' },
        @{ Browser = 'Opera GX'; Rel = 'Opera GX\opera.exe' },
        @{ Browser = 'Firefox'; Rel = 'Mozilla Firefox\firefox.exe' },
        @{ Browser = 'Internet Explorer'; Rel = 'Internet Explorer\iexplore.exe' }
    )
    $out = @()
    foreach ($base in $pf) {
        foreach ($m in $map) {
            $p = Join-BrowserPath $base $m.Rel
            if (Test-Path -LiteralPath $p) { $out += [pscustomobject]@{ Browser = $m.Browser; Path = $p; Version = (Get-ExeVersion $p); Scope = 'Machine' } }
        }
        $p2 = Join-Path $base 'Google\Chrome\Application\chrome.exe'
        if ($p2) { }
    }
    foreach ($u in Get-UserHomeDirs) {
        $userRels = @(
            @{ Browser = 'Chrome'; Rel = 'AppData\Local\Google\Chrome\Application\chrome.exe' },
            @{ Browser = 'Edge'; Rel = 'AppData\Local\Microsoft\Edge\Application\msedge.exe' },
            @{ Browser = 'Brave'; Rel = 'AppData\Local\BraveSoftware\Brave-Browser\Application\brave.exe' },
            @{ Browser = 'Vivaldi'; Rel = 'AppData\Local\Vivaldi\Application\vivaldi.exe' },
            @{ Browser = 'Opera'; Rel = 'AppData\Local\Programs\Opera\opera.exe' },
            @{ Browser = 'Opera GX'; Rel = 'AppData\Local\Programs\Opera GX\opera.exe' },
            @{ Browser = 'Firefox'; Rel = 'AppData\Local\Mozilla Firefox\firefox.exe' }
        )
        foreach ($m in $userRels) {
            $p = Join-BrowserPath $u.FullName $m.Rel
            if (Test-Path -LiteralPath $p) { $out += [pscustomobject]@{ Browser = $m.Browser; Path = $p; Version = (Get-ExeVersion $p); Scope = "User:$($u.Name)" } }
        }
    }
    $out
}

function Get-ChromiumFamilyDefs {
    @(
        [pscustomobject]@{ Browser = 'Chrome'; UserDataRel = 'AppData\Local\Google\Chrome\User Data'; SingleProfile = $false }
        [pscustomobject]@{ Browser = 'Edge'; UserDataRel = 'AppData\Local\Microsoft\Edge\User Data'; SingleProfile = $false }
        [pscustomobject]@{ Browser = 'Brave'; UserDataRel = 'AppData\Local\BraveSoftware\Brave-Browser\User Data'; SingleProfile = $false }
        [pscustomobject]@{ Browser = 'Vivaldi'; UserDataRel = 'AppData\Local\Vivaldi\User Data'; SingleProfile = $false }
        [pscustomobject]@{ Browser = 'Opera'; UserDataRel = 'AppData\Roaming\Opera Software\Opera Stable'; SingleProfile = $true }
        [pscustomobject]@{ Browser = 'Opera GX'; UserDataRel = 'AppData\Roaming\Opera Software\Opera GX Stable'; SingleProfile = $true }
    )
}

function Resolve-LocaleMessage {
    param([string]$ExtDir, [string]$Name, [string]$DefaultLocale)
    if (-not $Name -or $Name -notmatch '^__MSG_(.+)__$') { return $Name }
    $key = $Matches[1]
    $cands = @()
    if ($DefaultLocale) { $cands += $DefaultLocale }
    $cands += @('en', 'en_US', 'en_GB', 'en-US', 'en-GB')
    $cands = $cands | Select-Object -Unique
    foreach ($loc in $cands) {
        $f = Join-BrowserPath $ExtDir "_locales/$loc/messages.json"
        if (-not (Test-Path -LiteralPath $f)) { $f = Join-BrowserPath $ExtDir ('_locales/' + $loc.Replace('_','-') + '/messages.json') }
        if (-not (Test-Path -LiteralPath $f)) { continue }
        try {
            $j = Get-Content -LiteralPath $f -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json
            $node = $j.$key
            if ($node -and $node.message) { return [string]$node.message }
        } catch {}
    }
    # last resort: any locale folder
    $root = Join-BrowserPath $ExtDir '_locales'
    if (Test-Path -LiteralPath $root) {
        foreach ($d in Get-ChildItem -LiteralPath $root -Directory -ErrorAction SilentlyContinue) {
            $f = Join-Path $d.FullName 'messages.json'
            if (-not (Test-Path -LiteralPath $f)) { continue }
            try {
                $j = Get-Content -LiteralPath $f -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json
                $node = $j.$key
                if ($node -and $node.message) { return [string]$node.message }
            } catch {}
        }
    }
    return $Name
}

function ConvertTo-JsonStringList($Value) {
    if ($null -eq $Value) { return '' }
    if ($Value -is [string]) { return $Value }
    $arr = @()
    try { foreach ($x in @($Value)) { if ($null -ne $x) { $arr += [string]$x } } } catch { return [string]$Value }
    return ($arr -join ', ')
}

function Read-JsonFile([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
    try { return (Get-Content -LiteralPath $Path -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json) } catch {
        Write-BrowserLog "JSON parse failed for $Path : $($_.Exception.Message)"
        return $null
    }
}


function Get-ChromiumProfilesForUser {
    param([string]$User, [string]$UserHome)
    $out = @()
    foreach ($def in Get-ChromiumFamilyDefs) {
        $ud = Join-BrowserPath $UserHome $def.UserDataRel
        if (-not (Test-Path -LiteralPath $ud)) { continue }
        $profiles = @()
        $defaultDir = Join-Path $ud 'Default'
        $hasDefault = Test-Path -LiteralPath (Join-Path $defaultDir 'Preferences')
        $rootPrefs = Test-Path -LiteralPath (Join-Path $ud 'Preferences')
        if ($hasDefault -or (Get-ChildItem -LiteralPath $ud -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(Default|Profile \d+)$' })) {
            foreach ($d in @(Get-ChildItem -LiteralPath $ud -Directory -ErrorAction SilentlyContinue)) {
                if ($d.Name -match '^(System Profile|Crashpad|GrShaderCache|ShaderCache|pnacl|SwReporter|Safe Browsing|snapshots|Snapshots|BrowserMetrics|OptGuideOnDeviceModel)$') { continue }
                $pref = Join-Path $d.FullName 'Preferences'
                $hist = Join-Path $d.FullName 'History'
                if ((Test-Path -LiteralPath $pref) -or (Test-Path -LiteralPath $hist) -or (Test-Path -LiteralPath (Join-Path $d.FullName 'Extensions'))) {
                    $profiles += $d
                }
            }
        } elseif ($rootPrefs -or $def.SingleProfile) {
            # Opera-style: profile files live at the User Data root itself
            $profiles += (Get-Item -LiteralPath $ud)
        }
        $ls = Read-JsonFile (Join-Path $ud 'Local State')
        $info = $null
        if ($ls -and $ls.profile -and $ls.profile.info_cache) { $info = $ls.profile.info_cache }
        foreach ($d in $profiles) {
            $pname = if ($d.FullName.TrimEnd('\') -eq $ud.TrimEnd('\') -and $def.SingleProfile) { 'Default' } else { $d.Name }
            $display = $pname
            try { if ($info -and $info.$pname -and $info.$pname.name) { $display = [string]$info.$pname.name } } catch {}
            $mtime = $null
            foreach ($fn in @('Preferences', 'History', 'Cookies')) {
                $f = Join-Path $d.FullName $fn
                if (Test-Path -LiteralPath $f) {
                    $t = (Get-Item -LiteralPath $f).LastWriteTime
                    if (-not $mtime -or $t -gt $mtime) { $mtime = $t }
                }
            }
            if (-not $mtime) { $mtime = $d.LastWriteTime }
            $out += [pscustomobject]@{
                User = $User; Browser = $def.Browser; Profile = $pname; DisplayName = $display
                Path = $d.FullName; UserData = $ud; LastModified = $mtime; Engine = 'Chromium'
            }
        }
    }
    $out
}

function Get-FirefoxProfilesForUser {
    param([string]$User, [string]$UserHome)
    $ini = Join-BrowserPath $UserHome 'AppData/Roaming/Mozilla/Firefox/profiles.ini'
    $fxRoot = Join-BrowserPath $UserHome 'AppData/Roaming/Mozilla/Firefox'
    if (-not (Test-Path -LiteralPath $ini)) { return @() }
    $out = @(); $cur = @{}; $sections = @()
    foreach ($line in Get-Content -LiteralPath $ini -ErrorAction SilentlyContinue) {
        if ($line -match '^\s*\[(.+)\]\s*$') {
            if ($cur.Count) { $sections += ,[hashtable]$cur }
            $cur = @{ _Section = $Matches[1] }
        } elseif ($line -match '^\s*([^=]+)=(.*)$') {
            $cur[$Matches[1].Trim()] = $Matches[2].Trim()
        }
    }
    if ($cur.Count) { $sections += ,[hashtable]$cur }
    foreach ($s in $sections) {
        if ($s['_Section'] -notmatch '^(?i)Profile') { continue }
        $rel = $s['Path']; if (-not $rel) { continue }
        $pdir = if ($s['IsRelative'] -eq '1') { Join-Path $fxRoot ($rel -replace '/', [IO.Path]::DirectorySeparatorChar) } else { $rel }
        if (-not (Test-Path -LiteralPath $pdir)) { continue }
        $mtime = $null
        foreach ($fn in @('places.sqlite', 'prefs.js', 'extensions.json')) {
            $f = Join-Path $pdir $fn
            if (Test-Path -LiteralPath $f) {
                $t = (Get-Item -LiteralPath $f).LastWriteTime
                if (-not $mtime -or $t -gt $mtime) { $mtime = $t }
            }
        }
        $out += [pscustomobject]@{
            User = $User; Browser = 'Firefox'; Profile = $(if ($s['Name']) { $s['Name'] } else { Split-Path $pdir -Leaf })
            DisplayName = $(if ($s['Name']) { $s['Name'] } else { Split-Path $pdir -Leaf })
            Path = $pdir; UserData = $fxRoot; LastModified = $mtime; Engine = 'Firefox'
            IsDefault = ($s['Default'] -eq '1')
        }
    }
    $out
}

function Read-ChromiumExtensions {
    param($Profile)
    $out = @()
    $extRoot = Join-Path $Profile.Path 'Extensions'
    $pref = Read-JsonFile (Join-Path $Profile.Path 'Preferences')
    $spref = Read-JsonFile (Join-Path $Profile.Path 'Secure Preferences')
    $settings = $null
    if ($pref -and $pref.extensions -and $pref.extensions.settings) { $settings = $pref.extensions.settings }
    if ($spref -and $spref.extensions -and $spref.extensions.settings) {
        if (-not $settings) { $settings = $spref.extensions.settings }
    }
    $ids = @()
    if (Test-Path -LiteralPath $extRoot) {
        $ids += @(Get-ChildItem -LiteralPath $extRoot -Directory -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
    }
    if ($settings) {
        try { $ids += @($settings.PSObject.Properties | ForEach-Object { $_.Name }) } catch {}
    }
    $ids = $ids | Select-Object -Unique
    $seenRisky = 0
    foreach ($id in $ids) {
        if ($id -match '^(?:Temp|TempExt|_metadata)$') { continue }
        $verDir = $null; $manifest = $null; $ver = ''
        $idPath = Join-Path $extRoot $id
        if (Test-Path -LiteralPath $idPath) {
            $verDir = Get-ChildItem -LiteralPath $idPath -Directory -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
            if ($verDir) {
                $mf = Join-Path $verDir.FullName 'manifest.json'
                if (Test-Path -LiteralPath $mf) { $manifest = Read-JsonFile $mf; $ver = $verDir.Name }
            }
        }
        $name = ''; $perms = ''; $hosts = ''; $updateUrl = ''; $defaultLocale = ''
        if ($manifest) {
            $name = [string]$manifest.name
            $defaultLocale = [string]$manifest.default_locale
            if ($manifest.version) { $ver = [string]$manifest.version }
            $updateUrl = [string]$manifest.update_url
            $perms = ConvertTo-JsonStringList $manifest.permissions
            $hosts = ConvertTo-JsonStringList $manifest.host_permissions
            if ($manifest.name -match '^__MSG_') { $name = Resolve-LocaleMessage $verDir.FullName $manifest.name $defaultLocale }
        }
        $fromStore = ''; $disabled = ''; $installSrc = ''; $installTime = $null; $state = ''
        $st = $null
        if ($settings) { try { $st = $settings.$id } catch { $st = $null } }
        if ($st) {
            if ($st.from_webstore -ne $null) { $fromStore = [string]$st.from_webstore }
            if ($st.state -ne $null) { $state = [string]$st.state; if ([string]$st.state -eq '0') { $disabled = 'True' } else { $disabled = 'False' } }
            if ($st.path) { $installSrc = [string]$st.path }
            if ($st.install_parameter) { if ($installSrc) { $installSrc += '; ' }; $installSrc += [string]$st.install_parameter }
            if ($st.disable_reasons) { $disabled = "True ($($st.disable_reasons))" }
            $it = $null
            if ($st.install_time) { $it = $st.install_time }
            elseif ($st.first_install_time) { $it = $st.first_install_time }
            if ($it) { $installTime = ConvertFrom-WebKitTime $it }
            if (-not $updateUrl -and $st.manifest -and $st.manifest.update_url) { $updateUrl = [string]$st.manifest.update_url }
            if (-not $name -and $st.manifest -and $st.manifest.name) { $name = [string]$st.manifest.name }
        }
        if (-not $installTime -and $verDir) { $installTime = $verDir.CreationTime }
        $riskyList = @()
        $allPerm = "$perms, $hosts"
        foreach ($rk in @('<all_urls>', 'nativeMessaging', 'debugger', 'proxy', 'webRequest', 'webRequestBlocking', 'cookies', '*://*/*')) {
            if ($allPerm -match [regex]::Escape($rk)) { $riskyList += $rk }
        }
        $offStore = $false
        if ($updateUrl -and -not (Test-OfficialStoreUrl $updateUrl)) { $offStore = $true }
        if ($fromStore -eq 'False' -or $fromStore -eq 'false' -or $fromStore -eq '0') { $offStore = $true }
        $o = [pscustomobject]@{
            User = $Profile.User; Browser = $Profile.Browser; Profile = $Profile.Profile
            Id = $id; Name = $name; Version = $ver; Permissions = $perms; HostPermissions = $hosts
            UpdateUrl = $updateUrl; FromWebStore = $fromStore; Disabled = $disabled; State = $state
            InstallSource = $installSrc; InstallTime = $installTime
            OffStore = $offStore; RiskyPermissions = ($riskyList -join ', ')
        }
        $out += $o
        $label = "$($Profile.User)/$($Profile.Browser)/$($Profile.Profile) $name ($id)"
        if ($offStore -and $riskyList.Count) {
            if ($seenRisky -lt 40) { Add-BrowserFinding High $label "Off-store extension with risky permissions ($($riskyList -join ', ')); update_url=$updateUrl" }
            $seenRisky++
        } elseif ($offStore) {
            if ($seenRisky -lt 40) { Add-BrowserFinding Medium $label "Extension not from official web store (update_url=$updateUrl from_webstore=$fromStore)" }
            $seenRisky++
        } elseif ($riskyList.Count) {
            if ($seenRisky -lt 40) { Add-BrowserFinding Medium $label "Risky extension permissions: $($riskyList -join ', ')" }
            $seenRisky++
        }
    }
    $out
}

function Read-ChromiumSettings {
    param($Profile)
    $pref = Read-JsonFile (Join-Path $Profile.Path 'Preferences')
    $homepage = ''; $startup = ''; $searchName = ''; $searchUrl = ''; $proxyMode = ''; $proxyServer = ''; $proxyPac = ''
    if ($pref) {
        try { $homepage = [string]$pref.homepage } catch {}
        try {
            if ($pref.session) {
                $startup = ConvertTo-JsonStringList $pref.session.startup_urls
                if ($pref.session.restore_on_startup -ne $null) { $startup = "restore=$($pref.session.restore_on_startup); $startup" }
            }
        } catch {}
        try {
            $dsp = $pref.default_search_provider_data
            if ($dsp -and $dsp.template_url_data) {
                $searchName = [string]$dsp.template_url_data.short_name
                $searchUrl = [string]$dsp.template_url_data.url
                if (-not $searchName) { $searchName = [string]$dsp.template_url_data.keyword }
            } elseif ($pref.default_search_provider) {
                $searchName = [string]$pref.default_search_provider.name
                $searchUrl = [string]$pref.default_search_provider.search_url
            }
        } catch {}
        try {
            if ($pref.proxy) {
                $proxyMode = [string]$pref.proxy.mode
                $proxyServer = [string]$pref.proxy.server
                $proxyPac = [string]$pref.proxy.pac_url
            }
        } catch {}
    }
    if ($proxyMode -match '(?i)fixed_servers|pac_script' -or $proxyServer -or $proxyPac) {
        Add-BrowserFinding Medium "$($Profile.User)/$($Profile.Browser)/$($Profile.Profile) proxy" "Proxy set: mode=$proxyMode server=$proxyServer pac=$proxyPac"
    }
    [pscustomobject]@{
        User = $Profile.User; Browser = $Profile.Browser; Profile = $Profile.Profile
        Homepage = $homepage; StartupUrls = $startup; SearchName = $searchName; SearchUrl = $searchUrl
        ProxyMode = $proxyMode; ProxyServer = $proxyServer; ProxyPacUrl = $proxyPac
    }
}

function Save-RawDbCopy {
    param([string]$Source, [string]$User, [string]$Browser, [string]$ProfileName, [string]$Label, $List)
    $case = Get-BrowserCaseDir
    $destDir = Join-Path $case "browsers\raw\$User\$Browser\$ProfileName"
    $dest = Join-Path $destDir (Split-Path $Source -Leaf)
    if (Copy-SqliteSidecar $Source $dest) {
        $hash = Get-FileSha256Safe $dest
        $item = Get-Item -LiteralPath $dest -ErrorAction SilentlyContinue
        $List.Add([pscustomobject]@{
            User = $User; Browser = $Browser; Profile = $ProfileName; Label = $Label
            Source = $Source; Dest = $dest; SHA256 = $hash
            SizeBytes = $(if ($item) { $item.Length } else { 0 }); Warning = 'Raw DB may contain secrets (cookie values, encrypted passwords). Handle as sensitive evidence. Parsed CSV/JSON never include those fields.'
        }) | Out-Null
        return $dest
    }
    return $null
}

function Get-WorkCopy {
    param([string]$Source, [string]$WorkRoot, [string]$Tag)
    if (-not (Test-Path -LiteralPath $Source)) { return $null }
    $dest = Join-Path $WorkRoot ($Tag + '_' + [IO.Path]::GetFileName($Source))
    if (Copy-SqliteSidecar $Source $dest) { return $dest }
    return $null
}


function Read-ChromiumHistoryDbs {
    param($Profile, $Engine, [string]$WorkRoot, $RawList, [bool]$DoRaw, [bool]$SkipHistory)
    $result = @{ History = @(); Downloads = @(); Searches = @(); Cookies = @(); Logins = @(); TopSites = @(); AutofillCounts = @() }
    if ($SkipHistory) { return $result }
    $days = Get-BrowserDays
    $lim = Get-BrowserHistoryLimit
    $cutoff = Get-WebKitCutoff $days
    $user = $Profile.User; $br = $Profile.Browser; $pr = $Profile.Profile
    $histSrc = Join-Path $Profile.Path 'History'
    $cookieSrc = Join-Path $Profile.Path 'Cookies'
    $loginSrc = Join-Path $Profile.Path 'Login Data'
    $topSrc = Join-Path $Profile.Path 'Top Sites'
    $webSrc = Join-Path $Profile.Path 'Web Data'
    $networkCookie = Join-BrowserPath $Profile.Path 'Network/Cookies'
    if (-not (Test-Path -LiteralPath $cookieSrc) -and (Test-Path -LiteralPath $networkCookie)) { $cookieSrc = $networkCookie }

    if ($DoRaw) {
        foreach ($pair in @(@($histSrc, 'History'), @($cookieSrc, 'Cookies'), @($loginSrc, 'Login Data'), @($topSrc, 'Top Sites'), @($webSrc, 'Web Data'))) {
            if (Test-Path -LiteralPath $pair[0]) { [void](Save-RawDbCopy $pair[0] $user $br $pr $pair[1] $RawList) }
        }
    }

    if (-not $Engine) { return $result }

    $hcopy = Get-WorkCopy $histSrc $WorkRoot "$user-$br-$pr-History"
    if ($hcopy) {
        $q = "SELECT u.url AS url, u.title AS title, u.visit_count AS visit_count, u.typed_count AS typed_count, v.visit_time AS visit_time, v.transition AS transition, v.visit_duration AS visit_duration FROM visits v JOIN urls u ON u.id = v.url WHERE v.visit_time >= $cutoff ORDER BY v.visit_time DESC LIMIT $lim;"
        $rows = Invoke-WFSqliteQuery $hcopy $q $Engine
        if (-not $rows) {
            $q2 = "SELECT url, title, visit_count, typed_count, last_visit_time AS visit_time FROM urls WHERE last_visit_time >= $cutoff ORDER BY last_visit_time DESC LIMIT $lim;"
            $rows = Invoke-WFSqliteQuery $hcopy $q2 $Engine
        }
        $ipHits = 0; $pasteHits = 0
        foreach ($r in @($rows)) {
            $when = ConvertFrom-WebKitTime $r.visit_time
            $url = [string]$r.url
            $result.History += [pscustomobject]@{
                User = $user; Browser = $br; Profile = $pr; VisitTime = $when; Url = $url; Title = [string]$r.title
                VisitCount = $r.visit_count; TypedCount = $r.typed_count; Transition = $r.transition; Duration = $r.visit_duration
            }
            $hostName = Get-UrlHost $url
            if ((Test-IpHost $hostName) -and $ipHits -lt 15) { Add-BrowserFinding Medium "$user/$br/$pr history" "URL with IP host: $url"; $ipHits++ }
            if ((Test-PasteOrTunnelUrl $url) -and $pasteHits -lt 15) { Add-BrowserFinding Medium "$user/$br/$pr history" "Paste/file-share/tunnel/CDN URL: $url"; $pasteHits++ }
        }
        $dq = "SELECT target_path, tab_url, tab_referrer_url, referrer, start_time, end_time, danger_type, mime_type, original_mime_type, received_bytes, total_bytes, state, opened FROM downloads ORDER BY start_time DESC LIMIT $lim;"
        $drows = Invoke-WFSqliteQuery $hcopy $dq $Engine
        if (-not $drows) {
            $drows = Invoke-WFSqliteQuery $hcopy "SELECT * FROM downloads ORDER BY start_time DESC LIMIT $lim;" $Engine
        }
        foreach ($d in @($drows)) {
            $st = ConvertFrom-WebKitTime $d.start_time
            if ($days -gt 0 -and $st -and $st.ToUniversalTime() -lt [DateTime]::UtcNow.AddDays(-$days)) { continue }
            $target = [string]$d.target_path
            $tab = [string]$d.tab_url
            if (-not $tab) { $tab = [string]$d.referrer }
            $ref = [string]$d.referrer
            if ($d.tab_referrer_url) { if ($ref) { $ref = $ref + '; ' }; $ref = $ref + [string]$d.tab_referrer_url }
            $danger = $d.danger_type
            $result.Downloads += [pscustomobject]@{
                User = $user; Browser = $br; Profile = $pr; StartTime = $st; EndTime = (ConvertFrom-WebKitTime $d.end_time)
                TargetPath = $target; TabUrl = $tab; Referrer = $ref; DangerType = $danger
                MimeType = [string]$d.mime_type; ReceivedBytes = $d.received_bytes; TotalBytes = $d.total_bytes; State = $d.state
            }
            $from = $tab; if (-not $from) { $from = $ref }
            $hostName = Get-UrlHost $from
            $isHttp = $from -match '(?i)^http://'
            $isIp = Test-IpHost $hostName
            $isPaste = Test-PasteOrTunnelUrl $from
            if (Test-RiskyDownloadName $target $false -or (Test-RiskyDownloadName $from $false)) {
                $sev = 'Medium'
                if ($isHttp -or $isIp -or $isPaste) { $sev = 'High' }
                Add-BrowserFinding $sev "$user/$br/$pr download" "Downloaded $(Split-Path $target -Leaf) from $from"
            } elseif ((Test-RiskyDownloadName $target $true -or (Test-RiskyDownloadName $from $true)) -and ($isHttp -or $isIp -or $isPaste)) {
                Add-BrowserFinding High "$user/$br/$pr download" "Script (.js) downloaded from $from"
            }
            if ($danger -ne $null -and "$danger" -ne '' -and "$danger" -ne '0') {
                Add-BrowserFinding Medium "$user/$br/$pr download" "danger_type=$danger for $(Split-Path $target -Leaf) from $from"
            }
        }
        $sq = "SELECT k.term AS term, u.url AS url, u.last_visit_time AS last_visit_time FROM keyword_search_terms k JOIN urls u ON u.id = k.url_id ORDER BY u.last_visit_time DESC LIMIT $lim;"
        foreach ($s in @(Invoke-WFSqliteQuery $hcopy $sq $Engine)) {
            $result.Searches += [pscustomobject]@{
                User = $user; Browser = $br; Profile = $pr; Term = [string]$s.term; Url = [string]$s.url
                LastVisit = (ConvertFrom-WebKitTime $s.last_visit_time)
            }
        }
    }

    $ccopy = Get-WorkCopy $cookieSrc $WorkRoot "$user-$br-$pr-Cookies"
    if ($ccopy) {
        $cq = "SELECT host_key AS domain, name, creation_utc, expires_utc, is_secure, is_httponly, samesite, path FROM cookies;"
        $crows = Invoke-WFSqliteQuery $ccopy $cq $Engine
        if (-not $crows) {
            $crows = Invoke-WFSqliteQuery $ccopy "SELECT host_key AS domain, name, creation_utc, expires_utc FROM cookies;" $Engine
        }
        $cLim = [Math]::Min($lim * 2, 20000)
        $n = 0
        foreach ($c in @($crows)) {
            $n++; if ($n -gt $cLim) { break }
            $result.Cookies += [pscustomobject]@{
                User = $user; Browser = $br; Profile = $pr; Domain = [string]$c.domain; Name = [string]$c.name
                Created = (ConvertFrom-WebKitTime $c.creation_utc); Expires = (ConvertFrom-WebKitTime $c.expires_utc)
                Secure = $c.is_secure; HttpOnly = $c.is_httponly; SameSite = $c.samesite; Path = [string]$c.path
            }
        }
    }

    $lcopy = Get-WorkCopy $loginSrc $WorkRoot "$user-$br-$pr-Logins"
    if ($lcopy) {
        $lq = "SELECT origin_url, username_value, date_created, date_last_used, times_used FROM logins;"
        foreach ($l in @(Invoke-WFSqliteQuery $lcopy $lq $Engine)) {
            $result.Logins += [pscustomobject]@{
                User = $user; Browser = $br; Profile = $pr; OriginUrl = [string]$l.origin_url
                Username = [string]$l.username_value; Created = (ConvertFrom-WebKitTime $l.date_created)
                LastUsed = (ConvertFrom-WebKitTime $l.date_last_used); TimesUsed = $l.times_used
            }
        }
    }

    $tcopy = Get-WorkCopy $topSrc $WorkRoot "$user-$br-$pr-TopSites"
    if ($tcopy) {
        $trows = Invoke-WFSqliteQuery $tcopy "SELECT url, title, url_rank FROM top_sites ORDER BY url_rank LIMIT 100;" $Engine
        foreach ($t in @($trows)) {
            $result.TopSites += [pscustomobject]@{ User = $user; Browser = $br; Profile = $pr; Url = [string]$t.url; Title = [string]$t.title; Rank = $t.url_rank }
        }
    }

    $wcopy = Get-WorkCopy $webSrc $WorkRoot "$user-$br-$pr-WebData"
    if ($wcopy) {
        $tables = @(Invoke-WFSqliteQuery $wcopy "SELECT name FROM sqlite_master WHERE type='table';" $Engine | ForEach-Object { [string]$_.name })
        foreach ($tn in @('autofill', 'autofill_profiles', 'credit_cards', 'local_stored_cvc', 'server_credit_cards')) {
            if ($tables -notcontains $tn) { continue }
            $cnt = Invoke-WFSqliteQuery $wcopy "SELECT COUNT(*) AS n FROM $tn;" $Engine
            $n = $null
            if ($cnt -and $cnt.Count) { try { $n = [int]$cnt[0].n } catch { $n = $null } }
            if ($n -ne $null) {
                $result.AutofillCounts += [pscustomobject]@{ User = $user; Browser = $br; Profile = $pr; Table = $tn; Count = $n }
            }
        }
    }
    $result
}

function Read-FirefoxExtensions {
    param($Profile)
    $out = @()
    $f = Join-Path $Profile.Path 'extensions.json'
    $j = Read-JsonFile $f
    if (-not $j) { return $out }
    $addons = @()
    try { $addons = @($j.addons) } catch { return $out }
    foreach ($a in $addons) {
        $type = [string]$a.type
        if ($type -and $type -ne 'extension' -and $type -ne 'theme' -and $type -ne 'locale') {
            # still include extensions / themes; skip dictionaries maybe
        }
        $name = ''
        try { if ($a.defaultLocale -and $a.defaultLocale.name) { $name = [string]$a.defaultLocale.name } } catch {}
        if (-not $name) { try { $name = [string]$a.name } catch {} }
        $src = [string]$a.sourceURI
        $signed = $a.signedState
        $active = $a.active
        $install = $null
        if ($a.installDate) { $install = ConvertFrom-PRTime $a.installDate } elseif ($a.signedDate) { $install = ConvertFrom-PRTime $a.signedDate }
        $id = [string]$a.id
        $o = [pscustomobject]@{
            User = $Profile.User; Browser = 'Firefox'; Profile = $Profile.Profile
            Id = $id; Name = $name; Version = [string]$a.version; Type = $type
            Active = $active; SourceUri = $src; SignedState = $signed
            Location = [string]$a.location; InstallTime = $install
            OffStore = $false; RiskyPermissions = ''
        }
        if ($src -and -not (Test-OfficialStoreUrl $src) -and $src -notmatch '(?i)^file:') {
            $o.OffStore = $true
            Add-BrowserFinding Medium "$($Profile.User)/Firefox/$($Profile.Profile) $name ($id)" "Firefox add-on sourceURI not addons.mozilla.org: $src"
        }
        $out += $o
    }
    $out
}

function Read-FirefoxPrefs {
    param($Profile)
    $homepage = ''; $proxyType = ''; $proxyHttp = ''; $proxySsl = ''; $proxyPac = ''; $socks = ''
    foreach ($fn in @('prefs.js', 'user.js')) {
        $f = Join-Path $Profile.Path $fn
        if (-not (Test-Path -LiteralPath $f)) { continue }
        foreach ($line in Get-Content -LiteralPath $f -ErrorAction SilentlyContinue) {
            if ($line -match 'user_pref\(\s*"(browser\.startup\.homepage)"\s*,\s*"([^"]*)"') { $homepage = $Matches[2] }
            elseif ($line -match 'user_pref\(\s*"(network\.proxy\.type)"\s*,\s*(\d+)') { $proxyType = $Matches[2] }
            elseif ($line -match 'user_pref\(\s*"(network\.proxy\.http)"\s*,\s*"([^"]*)"') { $proxyHttp = $Matches[2] }
            elseif ($line -match 'user_pref\(\s*"(network\.proxy\.ssl)"\s*,\s*"([^"]*)"') { $proxySsl = $Matches[2] }
            elseif ($line -match 'user_pref\(\s*"(network\.proxy\.autoconfig_url)"\s*,\s*"([^"]*)"') { $proxyPac = $Matches[2] }
            elseif ($line -match 'user_pref\(\s*"(network\.proxy\.socks)"\s*,\s*"([^"]*)"') { $socks = $Matches[2] }
        }
    }
    if ($proxyType -in @('1', '2', '4') -or $proxyHttp -or $proxyPac -or $socks) {
        Add-BrowserFinding Medium "$($Profile.User)/Firefox/$($Profile.Profile) proxy" "Firefox proxy set: type=$proxyType http=$proxyHttp ssl=$proxySsl pac=$proxyPac socks=$socks"
    }
    [pscustomobject]@{
        User = $Profile.User; Browser = 'Firefox'; Profile = $Profile.Profile
        Homepage = $homepage; StartupUrls = ''; SearchName = ''; SearchUrl = ''
        ProxyMode = $proxyType; ProxyServer = $(@($proxyHttp, $proxySsl, $socks) | Where-Object { $_ } | Select-Object -First 3) -join '; '
        ProxyPacUrl = $proxyPac
    }
}

function Read-FirefoxDbs {
    param($Profile, $Engine, [string]$WorkRoot, $RawList, [bool]$DoRaw, [bool]$SkipHistory)
    $result = @{ History = @(); Downloads = @(); Cookies = @(); Logins = @() }
    if ($SkipHistory) { return $result }
    $days = Get-BrowserDays; $lim = Get-BrowserHistoryLimit; $cutoff = Get-PRTimeCutoff $days
    $user = $Profile.User; $pr = $Profile.Profile
    $places = Join-Path $Profile.Path 'places.sqlite'
    $cookies = Join-Path $Profile.Path 'cookies.sqlite'
    $logins = Join-Path $Profile.Path 'logins.json'
    if ($DoRaw) {
        foreach ($pair in @(@($places, 'places.sqlite'), @($cookies, 'cookies.sqlite'))) {
            if (Test-Path -LiteralPath $pair[0]) { [void](Save-RawDbCopy $pair[0] $user 'Firefox' $pr $pair[1] $RawList) }
        }
        if (Test-Path -LiteralPath $logins) {
            $case = Get-BrowserCaseDir
            $destDir = Join-Path $case "browsers\raw\$user\Firefox\$pr"
            $dest = Join-Path $destDir 'logins.json'
            if (Copy-LockedFile $logins $dest) {
                $RawList.Add([pscustomobject]@{
                    User = $user; Browser = 'Firefox'; Profile = $pr; Label = 'logins.json'; Source = $logins; Dest = $dest
                    SHA256 = (Get-FileSha256Safe $dest); SizeBytes = (Get-Item $dest).Length
                    Warning = 'Raw logins.json contains encrypted username/password blobs. Parsed CSV has only origin URL + created time (no secrets).'
                }) | Out-Null
            }
        }
    }
    if (-not $Engine) {
        # still parse logins.json metadata without sqlite
    }
    $pcopy = Get-WorkCopy $places $WorkRoot "$user-Firefox-$pr-places"
    if ($pcopy -and $Engine) {
        $q = "SELECT p.url AS url, p.title AS title, p.visit_count AS visit_count, p.typed AS typed_count, v.visit_date AS visit_time, v.visit_type AS transition FROM moz_historyvisits v JOIN moz_places p ON p.id = v.place_id WHERE v.visit_date >= $cutoff ORDER BY v.visit_date DESC LIMIT $lim;"
        $rows = Invoke-WFSqliteQuery $pcopy $q $Engine
        if (-not $rows) {
            $rows = Invoke-WFSqliteQuery $pcopy "SELECT url, title, visit_count, typed AS typed_count, last_visit_date AS visit_time FROM moz_places WHERE last_visit_date >= $cutoff ORDER BY last_visit_date DESC LIMIT $lim;" $Engine
        }
        $ipHits = 0; $pasteHits = 0
        foreach ($r in @($rows)) {
            $when = ConvertFrom-PRTime $r.visit_time
            $url = [string]$r.url
            $result.History += [pscustomobject]@{
                User = $user; Browser = 'Firefox'; Profile = $pr; VisitTime = $when; Url = $url; Title = [string]$r.title
                VisitCount = $r.visit_count; TypedCount = $r.typed_count; Transition = $r.transition; Duration = ''
            }
            $hostName = Get-UrlHost $url
            if ((Test-IpHost $hostName) -and $ipHits -lt 15) { Add-BrowserFinding Medium "$user/Firefox/$pr history" "URL with IP host: $url"; $ipHits++ }
            if ((Test-PasteOrTunnelUrl $url) -and $pasteHits -lt 15) { Add-BrowserFinding Medium "$user/Firefox/$pr history" "Paste/file-share/tunnel/CDN URL: $url"; $pasteHits++ }
        }
        $dq = "SELECT p.url AS url, n.name AS anno, a.content AS content, a.dateAdded AS dateAdded, a.lastModified AS lastModified FROM moz_annos a JOIN moz_anno_attributes n ON n.id = a.anno_attribute_id JOIN moz_places p ON p.id = a.place_id WHERE n.name IN ('downloads/destinationFileURI','downloads/metaData');"
        $byPlace = @{}
        foreach ($d in @(Invoke-WFSqliteQuery $pcopy $dq $Engine)) {
            $key = [string]$d.url
            if (-not $byPlace.ContainsKey($key)) { $byPlace[$key] = @{ Url = $key; Dest = ''; Meta = ''; DateAdded = $d.dateAdded; LastModified = $d.lastModified } }
            if ($d.anno -eq 'downloads/destinationFileURI') { $byPlace[$key].Dest = [string]$d.content }
            elseif ($d.anno -eq 'downloads/metaData') { $byPlace[$key].Meta = [string]$d.content }
            if ($d.dateAdded) { $byPlace[$key].DateAdded = $d.dateAdded }
        }
        foreach ($k in $byPlace.Keys) {
            $d = $byPlace[$k]
            $st = ConvertFrom-PRTime $d.DateAdded
            $target = $d.Dest -replace '^file:///', '' -replace '/', '\'
            try { $target = [Uri]::UnescapeDataString($target) } catch {}
            $result.Downloads += [pscustomobject]@{
                User = $user; Browser = 'Firefox'; Profile = $pr; StartTime = $st; EndTime = (ConvertFrom-PRTime $d.LastModified)
                TargetPath = $target; TabUrl = $d.Url; Referrer = ''; DangerType = ''
                MimeType = ''; ReceivedBytes = ''; TotalBytes = ''; State = $d.Meta
            }
            $from = $d.Url
            $hostName = Get-UrlHost $from
            $isHttp = $from -match '(?i)^http://'
            $isIp = Test-IpHost $hostName
            $isPaste = Test-PasteOrTunnelUrl $from
            if (Test-RiskyDownloadName $target $false -or (Test-RiskyDownloadName $from $false)) {
                $sev = 'Medium'
                if ($isHttp -or $isIp -or $isPaste) { $sev = 'High' }
                Add-BrowserFinding $sev "$user/Firefox/$pr download" "Downloaded $(Split-Path $target -Leaf) from $from"
            }
        }
    }
    $ccopy = Get-WorkCopy $cookies $WorkRoot "$user-Firefox-$pr-cookies"
    if ($ccopy -and $Engine) {
        $cq = "SELECT host AS domain, name, creationTime, expiry, isSecure, isHttpOnly, sameSite, path FROM moz_cookies;"
        $cLim = [Math]::Min($lim * 2, 20000); $n = 0
        foreach ($c in @(Invoke-WFSqliteQuery $ccopy $cq $Engine)) {
            $n++; if ($n -gt $cLim) { break }
            $result.Cookies += [pscustomobject]@{
                User = $user; Browser = 'Firefox'; Profile = $pr; Domain = [string]$c.domain; Name = [string]$c.name
                Created = (ConvertFrom-PRTime $c.creationTime); Expires = (ConvertFrom-UnixSeconds $c.expiry)
                Secure = $c.isSecure; HttpOnly = $c.isHttpOnly; SameSite = $c.sameSite; Path = [string]$c.path
            }
        }
    }
    if (Test-Path -LiteralPath $logins) {
        $lj = Read-JsonFile $logins
        if ($lj -and $lj.logins) {
            foreach ($l in @($lj.logins)) {
                $created = $null
                if ($l.timeCreated) {
                    # timeCreated is milliseconds since epoch in logins.json
                    try { $created = [DateTimeOffset]::FromUnixTimeMilliseconds([int64]$l.timeCreated).LocalDateTime } catch {
                        $created = ConvertFrom-PRTime $l.timeCreated
                    }
                }
                $result.Logins += [pscustomobject]@{
                    User = $user; Browser = 'Firefox'; Profile = $pr; OriginUrl = [string]$l.hostname
                    Username = ''; Created = $created
                    LastUsed = $null; TimesUsed = $l.timesUsed
                }
            }
        }
    }
    $result
}


function Get-PolicyValues([string]$KeyPath, [string]$Scope, [string]$User, [string]$Browser) {
    $rows = @()
    if (-not (Test-Path -LiteralPath $KeyPath)) { return $rows }
    try {
        $item = Get-Item -LiteralPath $KeyPath -ErrorAction Stop
        foreach ($n in $item.GetValueNames()) {
            $v = $item.GetValue($n)
            if ($v -is [array]) { $v = ($v | ForEach-Object { "$_" }) -join '; ' }
            $rows += [pscustomobject]@{
                User = $User; Browser = $Browser; Scope = $Scope; Key = $KeyPath; Name = $n; Value = [string]$v
            }
        }
        foreach ($sk in Get-ChildItem -LiteralPath $KeyPath -ErrorAction SilentlyContinue) {
            $rows += Get-PolicyValues $sk.PSPath $Scope $User $Browser
        }
    } catch {}
    $rows
}

function Read-BrowserPolicies {
    $out = @()
    $machine = @(
        @{ Browser = 'Chrome'; Key = 'HKLM:\SOFTWARE\Policies\Google\Chrome' },
        @{ Browser = 'Edge'; Key = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' },
        @{ Browser = 'Brave'; Key = 'HKLM:\SOFTWARE\Policies\BraveSoftware\Brave' },
        @{ Browser = 'Firefox'; Key = 'HKLM:\SOFTWARE\Policies\Mozilla\Firefox' },
        @{ Browser = 'Internet Explorer'; Key = 'HKLM:\SOFTWARE\Policies\Microsoft\Internet Explorer' },
        @{ Browser = 'Legacy Edge'; Key = 'HKLM:\SOFTWARE\Policies\Microsoft\MicrosoftEdge' }
    )
    foreach ($m in $machine) { $out += Get-PolicyValues $m.Key 'HKLM' '' $m.Browser }

    $hives = @()
    if (Get-Command Get-UserHiveRoots -ErrorAction SilentlyContinue) {
        $hives = @(Get-UserHiveRoots)
    } else {
        $hives = @([pscustomobject]@{ User = $env:USERNAME; Root = 'HKCU:'; SID = ''; Source = 'HKCU' })
    }
    $rel = @(
        @{ Browser = 'Chrome'; Rel = 'Software\Policies\Google\Chrome' },
        @{ Browser = 'Edge'; Rel = 'Software\Policies\Microsoft\Edge' },
        @{ Browser = 'Brave'; Rel = 'Software\Policies\BraveSoftware\Brave' },
        @{ Browser = 'Firefox'; Rel = 'Software\Policies\Mozilla\Firefox' },
        @{ Browser = 'Internet Explorer'; Rel = 'Software\Policies\Microsoft\Internet Explorer' },
        @{ Browser = 'Legacy Edge'; Rel = 'Software\Policies\Microsoft\MicrosoftEdge' }
    )
    foreach ($h in $hives) {
        foreach ($r in $rel) {
            $k = ($h.Root.TrimEnd('\') + '\' + $r.Rel)
            $out += Get-PolicyValues $k "User:$($h.Source)" $h.User $r.Browser
        }
    }

    # Firefox policies.json next to the install
    $fxBins = @(Get-InstalledBrowserBins | Where-Object { $_.Browser -eq 'Firefox' })
    foreach ($b in $fxBins) {
        $dir = Split-Path -Parent $b.Path
        $pj = Join-BrowserPath $dir 'distribution/policies.json'
        if (Test-Path -LiteralPath $pj) {
            $raw = ''
            try { $raw = Get-Content -LiteralPath $pj -Raw -Encoding UTF8 } catch {}
            $out += [pscustomobject]@{
                User = ''; Browser = 'Firefox'; Scope = "File:$pj"; Key = $pj; Name = 'policies.json'; Value = $raw
            }
        }
    }

    foreach ($row in $out) {
        if ($row.Key -match 'ExtensionInstallForcelist' -or $row.Name -match 'ExtensionInstallForcelist' -or ($row.Key -match 'ExtensionSettings' -and $row.Value -match 'force_installed|force-installed')) {
            $idPart = $row.Value
            $official = Test-OfficialStoreUrl $row.Value
            $sev = 'Medium'
            if ($row.Value -and -not $official -and $row.Value -match 'https?://') { $sev = 'High' }
            Add-BrowserFinding $sev "Forced extension ($($row.Browser)/$($row.Scope))" "$($row.Name)=$idPart"
        }
        if ($row.Name -match '(?i)Proxy' -and $row.Value) {
            Add-BrowserFinding Medium "Browser policy proxy ($($row.Browser))" "$($row.Key) $($row.Name)=$($row.Value)"
        }
    }
    $out
}


# ---- Internet Explorer / legacy Edge (EdgeHTML / UWP) -----------------------
# WebCacheV01.dat is an ESE database typically locked by dllhost/taskhostw.
# History inside it is NOT parsed here (esent.dll interop is too risky on a live host).
# We copy it out (VSS via esentutl /y /vss when admin, else a read-share copy) for offline
# analysis. Processes are never killed. Cheap artifacts (TypedURLs, BHOs, settings) are parsed.

function Get-EsentutlPath {
    if ($env:SystemRoot) {
        $c = Join-Path $env:SystemRoot 'System32\esentutl.exe'
        if (Test-Path -LiteralPath $c) { return $c }
    }
    $cmd = Get-Command esentutl.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    return $null
}

function Copy-EseFile {
    param([string]$Source, [string]$Dest)
    $result = [pscustomobject]@{ Ok = $false; Method = 'None'; Error = ''; Dest = $Dest }
    if (-not (Test-Path -LiteralPath $Source -PathType Leaf)) { $result.Error = 'Source missing'; return $result }
    $dir = Split-Path -Parent $Dest
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $esent = Get-EsentutlPath
    $isAdmin = $false
    if ($Global:WF -and $Global:WF.IsAdmin) { $isAdmin = [bool]$Global:WF.IsAdmin }
    if ($isAdmin -and $esent) {
        try {
            $out = & $esent /y $Source /d $Dest /vss /o 2>&1
            if ((Test-Path -LiteralPath $Dest) -and ((Get-Item -LiteralPath $Dest).Length -gt 0)) {
                $result.Ok = $true; $result.Method = 'esentutl /y /vss'
                return $result
            }
            $result.Error = "esentutl /y /vss did not produce a file: $out"
        } catch { $result.Error = "esentutl /vss: $($_.Exception.Message)" }
    }
    if (Copy-LockedFile $Source $Dest) {
        $result.Ok = $true
        if ($result.Method -eq 'None') { $result.Method = 'FileShare.ReadWrite' }
        else { $result.Method = $result.Method + '; fallback FileShare.ReadWrite' }
        $result.Error = ''
        return $result
    }
    if (-not $result.Error) { $result.Error = 'Copy failed; WebCache is typically locked by dllhost.exe or taskhostw.exe. Processes were not terminated.' }
    $result.Method = 'Failed'
    return $result
}

function Get-EseHeaderState([string]$CopyPath) {
    $esent = Get-EsentutlPath
    if (-not $esent -or -not (Test-Path -LiteralPath $CopyPath)) { return '' }
    try {
        $out = & $esent /mh $CopyPath /o 2>&1 | Out-String
        if ($out -match '(?im)^\s*State:\s*(.+)$') { return $Matches[1].Trim() }
        return ''
    } catch { return '' }
}

function Get-LikelyWebCacheLockers {
    $names = @('dllhost', 'taskhostw', 'iexplore', 'MicrosoftEdge', 'RuntimeBroker')
    $found = @()
    foreach ($n in $names) {
        foreach ($p in @(Get-Process -Name $n -ErrorAction SilentlyContinue)) {
            $found += "$($p.Name):$($p.Id)"
        }
    }
    return ($found -join ', ')
}

function Copy-WebCacheForUser {
    param([string]$User, [string]$UserHome, $RawList, [bool]$DoRaw)
    $rel = 'AppData\Local\Microsoft\Windows\WebCache'
    $dir = Join-BrowserPath $UserHome $rel
    $dat = Join-BrowserPath $dir 'WebCacheV01.dat'
    $row = [pscustomobject]@{
        User = $User; Browser = 'IE/Legacy Edge'; Path = $dat; Present = $false
        SizeBytes = 0; LastWriteTime = $null; Locked = $false; CopyMethod = ''; Dest = ''; SHA256 = ''
        SidecarsCopied = ''; EseState = ''; Error = ''; LikelyLockers = ''
        Note = 'ESE database (not parsed). Offline: NirSoft BrowsingHistoryView or ESEDatabaseView (not bundled). Raw copy may include cached content and URLs with tokens - treat as sensitive.'
    }
    if (-not (Test-Path -LiteralPath $dat)) {
        if (Test-Path -LiteralPath $dir) { $row.Present = $false; $row.Error = "WebCache folder exists but WebCacheV01.dat is missing: $dir"; $row.Path = $dir }
        return $row
    }
    $item = Get-Item -LiteralPath $dat -Force -ErrorAction SilentlyContinue
    $row.Present = $true
    if ($item) { $row.SizeBytes = $item.Length; $row.LastWriteTime = $item.LastWriteTime }
    $row.LikelyLockers = Get-LikelyWebCacheLockers

    $case = Get-BrowserCaseDir
    $destDir = Join-Path $case "browsers\raw\$User\IE\WebCache"
    $dest = Join-Path $destDir 'WebCacheV01.dat'
    $copy = Copy-EseFile -Source $dat -Dest $dest
    $row.CopyMethod = $copy.Method
    if (-not $copy.Ok) {
        $row.Locked = $true
        $row.Error = $copy.Error
        Write-BrowserLog "WebCache copy failed for $User : $($copy.Error)"
        return $row
    }
    $row.Dest = $dest
    $row.SHA256 = Get-FileSha256Safe $dest
    $row.EseState = Get-EseHeaderState $dest

    $side = @()
    $patterns = @('WebCacheV01.jfm', 'WebCacheV01*.jfm', 'V01*.log', 'V01.chk', '*.jrs')
    $copiedNames = @()
    foreach ($pat in $patterns) {
        foreach ($f in @(Get-ChildItem -LiteralPath $dir -Force -File -Filter $pat -ErrorAction SilentlyContinue)) {
            if ($f.Name -eq 'WebCacheV01.dat') { continue }
            if ($copiedNames -contains $f.Name) { continue }
            $sd = Join-Path $destDir $f.Name
            $sc = Copy-EseFile -Source $f.FullName -Dest $sd
            if ($sc.Ok) {
                $copiedNames += $f.Name
                $side += ("{0} SHA256={1}" -f $f.Name, (Get-FileSha256Safe $sd))
                if ($DoRaw -or $true) {
                    # sidecars always accompany a successful dat copy
                }
            }
        }
    }
    $row.SidecarsCopied = ($side -join '; ')
    if ($null -ne $RawList) {
        [void]$RawList.Add([pscustomobject]@{
            User = $User; Browser = 'IE/Legacy Edge'; Profile = 'WebCache'; Label = 'WebCacheV01.dat'
            Source = $dat; Dest = $dest; SHA256 = $row.SHA256; SizeBytes = $row.SizeBytes
            Warning = $row.Note
        })
        foreach ($n in $copiedNames) {
            $sd = Join-Path $destDir $n
            [void]$RawList.Add([pscustomobject]@{
                User = $User; Browser = 'IE/Legacy Edge'; Profile = 'WebCache'; Label = $n
                Source = (Join-BrowserPath $dir $n); Dest = $sd; SHA256 = (Get-FileSha256Safe $sd)
                SizeBytes = $(if (Test-Path -LiteralPath $sd) { (Get-Item -LiteralPath $sd).Length } else { 0 })
                Warning = $row.Note
            })
        }
    }
    $row
}

function Get-IeVersionInfo {
    $svc = ''; $ver = ''; $exe = ''; $exeVer = ''
    try {
        $p = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Internet Explorer' -ErrorAction SilentlyContinue
        if ($p) {
            if ($p.svcVersion) { $svc = [string]$p.svcVersion }
            if ($p.Version) { $ver = [string]$p.Version }
        }
    } catch {}
    foreach ($base in @(${env:ProgramFiles}, ${env:ProgramFiles(x86)})) {
        if (-not $base) { continue }
        $c = Join-BrowserPath $base 'Internet Explorer\iexplore.exe'
        if (Test-Path -LiteralPath $c) { $exe = $c; $exeVer = Get-ExeVersion $c; break }
    }
    [pscustomobject]@{ Product = 'Internet Explorer'; SvcVersion = $svc; Version = $ver; ExePath = $exe; ExeVersion = $exeVer }
}

function Read-TypedUrlsFromHive {
    param([string]$HiveRoot, [string]$User)
    $out = @()
    $urlsKey = $HiveRoot.TrimEnd('\') + '\Software\Microsoft\Internet Explorer\TypedURLs'
    $timeKey = $HiveRoot.TrimEnd('\') + '\Software\Microsoft\Internet Explorer\TypedURLsTime'
    if (-not (Test-Path -LiteralPath $urlsKey -ErrorAction SilentlyContinue)) { return $out }
    $days = Get-BrowserDays
    $cutoff = [DateTime]::UtcNow.AddDays(-$days)
    $times = @{}
    if (Test-Path -LiteralPath $timeKey -ErrorAction SilentlyContinue) {
        try {
            $ti = Get-Item -LiteralPath $timeKey -ErrorAction Stop
            foreach ($n in $ti.GetValueNames()) { $times[$n] = ConvertFrom-FileTimeValue ($ti.GetValue($n)) }
        } catch {}
    }
    try {
        $ui = Get-Item -LiteralPath $urlsKey -ErrorAction Stop
        foreach ($n in $ui.GetValueNames()) {
            $url = [string]$ui.GetValue($n)
            $utc = $null
            if ($times.ContainsKey($n)) { $utc = $times[$n] }
            if ($utc -and $utc.ToUniversalTime() -lt $cutoff) { continue }
            $local = $null
            if ($utc) { $local = $utc.ToLocalTime() }
            $out += [pscustomobject]@{
                User = $User; Browser = 'Internet Explorer'; Url = $url; ValueName = $n
                TypedTime = $local
                TypedTimeUtc = $(if ($utc) { $utc.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss') + ' UTC' } else { '' })
                Hive = $HiveRoot
            }
            $hostName = Get-UrlHost $url
            if (Test-IpHost $hostName) { Add-BrowserFinding Medium "$User/IE TypedURL" "Typed URL to bare IP: $url" }
        }
    } catch {}
    $out
}

function Read-IeSettingsFromHive {
    param([string]$HiveRoot, [string]$User)
    $main = $HiveRoot.TrimEnd('\') + '\Software\Microsoft\Internet Explorer\Main'
    $inet = $HiveRoot.TrimEnd('\') + '\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    $scopes = $HiveRoot.TrimEnd('\') + '\Software\Microsoft\Internet Explorer\SearchScopes'
    $start = ''; $searchPage = ''; $defaultPage = ''; $searchBar = ''
    $proxyEnable = ''; $proxyServer = ''; $autoConfig = ''; $searchName = ''; $searchUrl = ''
    try {
        if (Test-Path -LiteralPath $main -ErrorAction SilentlyContinue) {
            $p = Get-ItemProperty -LiteralPath $main -ErrorAction SilentlyContinue
            if ($p) {
                if ($p.'Start Page') { $start = [string]$p.'Start Page' }
                if ($p.'Search Page') { $searchPage = [string]$p.'Search Page' }
                if ($p.Default_Page_URL) { $defaultPage = [string]$p.Default_Page_URL }
                if ($p.'Search Bar') { $searchBar = [string]$p.'Search Bar' }
            }
        }
    } catch {}
    try {
        if (Test-Path -LiteralPath $inet -ErrorAction SilentlyContinue) {
            $p = Get-ItemProperty -LiteralPath $inet -ErrorAction SilentlyContinue
            if ($p) {
                if ($p.ProxyEnable -ne $null) { $proxyEnable = [string]$p.ProxyEnable }
                if ($p.ProxyServer) { $proxyServer = [string]$p.ProxyServer }
                if ($p.AutoConfigURL) { $autoConfig = [string]$p.AutoConfigURL }
            }
        }
    } catch {}
    try {
        if (Test-Path -LiteralPath $scopes -ErrorAction SilentlyContinue) {
            $defId = $null
            $sp = Get-ItemProperty -LiteralPath $scopes -ErrorAction SilentlyContinue
            if ($sp -and $sp.DefaultScope) { $defId = [string]$sp.DefaultScope }
            $use = $scopes
            if ($defId) { $use = Join-Path $scopes $defId }
            if (Test-Path -LiteralPath $use -ErrorAction SilentlyContinue) {
                $d = Get-ItemProperty -LiteralPath $use -ErrorAction SilentlyContinue
                if ($d) {
                    if ($d.DisplayName) { $searchName = [string]$d.DisplayName }
                    if ($d.URL) { $searchUrl = [string]$d.URL }
                }
            }
        }
    } catch {}
    if ($proxyEnable -eq '1' -or $proxyServer -or $autoConfig) {
        Add-BrowserFinding Medium "$User/IE proxy" "IE/WinINET proxy set: ProxyEnable=$proxyEnable server=$proxyServer pac=$autoConfig"
    }
    [pscustomobject]@{
        User = $User; Browser = 'Internet Explorer'; Profile = 'HKCU'
        Homepage = $start; StartupUrls = $defaultPage; SearchName = $(if ($searchName) { $searchName } else { $searchPage })
        SearchUrl = $(if ($searchUrl) { $searchUrl } else { $searchBar })
        ProxyMode = $(if ($proxyEnable -eq '1') { 'ProxyEnable=1' } elseif ($autoConfig) { 'PAC' } else { $proxyEnable })
        ProxyServer = $proxyServer; ProxyPacUrl = $autoConfig
    }
}

function Resolve-ClsidServer([string]$Clsid) {
    $name = ''; $dll = ''
    $roots = @('HKLM:\SOFTWARE\Classes\CLSID', 'HKLM:\SOFTWARE\WOW6432Node\Classes\CLSID', 'HKLM:\SOFTWARE\Classes\WOW6432Node\CLSID')
    foreach ($r in $roots) {
        $k = Join-Path $r $Clsid
        if (-not (Test-Path -LiteralPath $k -ErrorAction SilentlyContinue)) { continue }
        try {
            $p = Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue
            if ($p -and $p.'(default)' -and -not $name) { $name = [string]$p.'(default)' }
            # PS 5.1 default value
            if (-not $name) {
                $item = Get-Item -LiteralPath $k -ErrorAction SilentlyContinue
                if ($item) { $name = [string]$item.GetValue('') }
            }
        } catch {}
        $inproc = Join-Path $k 'InprocServer32'
        if (Test-Path -LiteralPath $inproc -ErrorAction SilentlyContinue) {
            try {
                $ip = Get-Item -LiteralPath $inproc -ErrorAction SilentlyContinue
                if ($ip) { $v = [string]$ip.GetValue(''); if ($v) { $dll = $v } }
            } catch {}
        }
        if ($name -or $dll) { break }
    }
    if ($dll) { $dll = [Environment]::ExpandEnvironmentVariables($dll) }
    [pscustomobject]@{ Name = $name; Dll = $dll }
}

function Read-IeBhos {
    $out = @()
    $keys = @(
        @{ Scope = 'HKLM'; Key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects' },
        @{ Scope = 'HKLM-WOW64'; Key = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects' }
    )
    $hives = @()
    if (Get-Command Get-UserHiveRoots -ErrorAction SilentlyContinue) { $hives = @(Get-UserHiveRoots) }
    else { $hives = @([pscustomobject]@{ User = $env:USERNAME; Root = 'HKCU:'; Source = 'HKCU' }) }
    foreach ($h in $hives) {
        $keys += @{ Scope = "HKCU:$($h.User)"; Key = ($h.Root.TrimEnd('\') + '\Software\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects') }
        $keys += @{ Scope = "HKCU-WOW64:$($h.User)"; Key = ($h.Root.TrimEnd('\') + '\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects') }
    }
    $seen = @{}
    foreach ($k in $keys) {
        if (-not (Test-Path -LiteralPath $k.Key -ErrorAction SilentlyContinue)) { continue }
        foreach ($sk in Get-ChildItem -LiteralPath $k.Key -ErrorAction SilentlyContinue) {
            $id = $sk.PSChildName
            $uniq = "$($k.Scope)|$id"
            if ($seen.ContainsKey($uniq)) { continue }
            $seen[$uniq] = $true
            $res = Resolve-ClsidServer $id
            $sig = [pscustomobject]@{ SigStatus = ''; Signer = ''; SHA256 = '' }
            if ($res.Dll -and (Get-Command Get-SigInfo -ErrorAction SilentlyContinue) -and -not ($Global:WF -and $Global:WF.Quick)) {
                $sig = Get-SigInfo $res.Dll
            }
            $unknown = (-not $res.Name -and -not $res.Dll)
            $unsigned = ($sig.SigStatus -and $sig.SigStatus -ne 'Valid')
            $nonMs = ($res.Dll -and $sig.Signer -and $sig.Signer -notmatch 'O=Microsoft')
            if ($unknown -or $unsigned -or $nonMs) {
                $why = @()
                if ($unknown) { $why += 'unresolved CLSID (no name/DLL)' }
                if ($unsigned) { $why += "signature $($sig.SigStatus)" }
                if ($nonMs) { $why += "non-Microsoft signer: $($sig.Signer)" }
                Add-BrowserFinding Medium "IE BHO $id" ("$($k.Scope) $($res.Name) $($res.Dll) - " + ($why -join '; '))
            }
            $out += [pscustomobject]@{
                Scope = $k.Scope; Clsid = $id; Name = $res.Name; Dll = $res.Dll
                SigStatus = $sig.SigStatus; Signer = $sig.Signer; SHA256 = $sig.SHA256
            }
        }
    }
    $out
}

function Read-IeExtensionsAndToolbars {
    $out = @()
    $specs = @(
        @{ Kind = 'Extension'; Key = 'HKLM:\SOFTWARE\Microsoft\Internet Explorer\Extensions' },
        @{ Kind = 'Extension'; Key = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Internet Explorer\Extensions' },
        @{ Kind = 'Toolbar'; Key = 'HKLM:\SOFTWARE\Microsoft\Internet Explorer\Toolbar' },
        @{ Kind = 'ExplorerBar'; Key = 'HKLM:\SOFTWARE\Microsoft\Internet Explorer\Explorer Bars' }
    )
    $hives = @()
    if (Get-Command Get-UserHiveRoots -ErrorAction SilentlyContinue) { $hives = @(Get-UserHiveRoots) }
    else { $hives = @([pscustomobject]@{ User = $env:USERNAME; Root = 'HKCU:'; Source = 'HKCU' }) }
    foreach ($h in $hives) {
        $specs += @{ Kind = 'Extension'; Key = ($h.Root.TrimEnd('\') + '\Software\Microsoft\Internet Explorer\Extensions'); ScopeUser = $h.User }
        $specs += @{ Kind = 'Toolbar'; Key = ($h.Root.TrimEnd('\') + '\Software\Microsoft\Internet Explorer\Toolbar'); ScopeUser = $h.User }
    }
    foreach ($sp in $specs) {
        if (-not (Test-Path -LiteralPath $sp.Key -ErrorAction SilentlyContinue)) { continue }
        $user = ''
        if ($sp.ContainsKey('ScopeUser')) { $user = $sp.ScopeUser }
        try {
            $item = Get-Item -LiteralPath $sp.Key -ErrorAction Stop
            foreach ($n in $item.GetValueNames()) {
                $val = [string]$item.GetValue($n)
                $clsid = $n; $dll = ''; $name = $val
                if ($n -match '^\{') { $res = Resolve-ClsidServer $n; if ($res.Name) { $name = $res.Name }; $dll = $res.Dll }
                $out += [pscustomobject]@{ User = $user; Kind = $sp.Kind; Key = $sp.Key; Clsid = $clsid; Name = $name; Value = $val; Dll = $dll }
            }
        } catch {}
        foreach ($sk in Get-ChildItem -LiteralPath $sp.Key -ErrorAction SilentlyContinue) {
            $p = $null
            try { $p = Get-ItemProperty -LiteralPath $sk.PSPath -ErrorAction SilentlyContinue } catch {}
            $name = ''; $clsid = $sk.PSChildName; $exec = ''; $dll = ''
            if ($p) {
                foreach ($prop in @('ButtonText', 'MenuText', 'BandName', 'Name')) { if ($p.$prop) { $name = [string]$p.$prop; break } }
                if ($p.CLSID) { $clsid = [string]$p.CLSID }
                if ($p.Exec) { $exec = [string]$p.Exec }
                if ($p.ClsidExtension) { $clsid = [string]$p.ClsidExtension }
            }
            $res = Resolve-ClsidServer $clsid
            if (-not $name -and $res.Name) { $name = $res.Name }
            if ($res.Dll) { $dll = $res.Dll }
            $out += [pscustomobject]@{ User = $user; Kind = $sp.Kind; Key = $sk.PSPath; Clsid = $clsid; Name = $name; Value = $exec; Dll = $dll }
        }
    }
    $out
}

function Get-LegacyEdgeInfo {
    param([string]$User, [string]$UserHome)
    $family = 'Microsoft.MicrosoftEdge_8wekyb3d8bbwe'
    $pkgDir = Join-BrowserPath $UserHome "AppData\Local\Packages\$family"
    $sysDir = $null
    if ($env:SystemRoot) { $sysDir = Join-BrowserPath $env:SystemRoot "SystemApps\$family" }
    $present = $false
    $install = ''
    $version = ''
    try {
        $pkg = $null
        if ($Global:WF -and $Global:WF.IsAdmin) {
            $pkg = Get-AppxPackage -AllUsers -Name 'Microsoft.MicrosoftEdge' -ErrorAction SilentlyContinue | Where-Object { $_.PackageFamilyName -eq $family -or $_.Name -eq 'Microsoft.MicrosoftEdge' } | Select-Object -First 1
        }
        if (-not $pkg) { $pkg = Get-AppxPackage -Name 'Microsoft.MicrosoftEdge' -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq 'Microsoft.MicrosoftEdge' } | Select-Object -First 1 }
        if ($pkg) { $present = $true; $install = [string]$pkg.InstallLocation; $version = [string]$pkg.Version }
    } catch {}
    if (-not $present -and $sysDir -and (Test-Path -LiteralPath $sysDir)) { $present = $true; $install = $sysDir }
    if (Test-Path -LiteralPath $pkgDir) { $present = $true }

    $listing = @()
    if (Test-Path -LiteralPath $pkgDir) {
        $max = 250; $n = 0
        $queue = New-Object System.Collections.Queue
        $queue.Enqueue($pkgDir)
        try {
            while ($queue.Count -gt 0 -and $n -le $max) {
                $cur = [string]$queue.Dequeue()
                $children = @()
                try { $children = [IO.Directory]::GetFileSystemEntries($cur) } catch { continue }
                foreach ($e in $children) {
                    $n++; if ($n -gt $max) { break }
                    $rel = $e.Substring($pkgDir.Length).TrimStart('\', '/')
                    $depth = @($rel -split '[\\/]' | Where-Object { $_ }).Count
                    $isDir = $false
                    try { $isDir = [IO.Directory]::Exists($e) } catch {}
                    if ($isDir -and $depth -lt 4) { $queue.Enqueue($e) }
                    if ($depth -gt 4) { continue }
                    $size = $null; $mtime = $null
                    try {
                        if ($isDir) { $mtime = [IO.Directory]::GetLastWriteTime($e) }
                        else { $fi = [IO.FileInfo]$e; $size = $fi.Length; $mtime = $fi.LastWriteTime }
                    } catch {}
                    $listing += [pscustomobject]@{
                        User = $User; Package = $family; Present = $true; InstallLocation = $install; Version = $version
                        DataRoot = $pkgDir; RelativePath = $rel; Type = $(if ($isDir) { 'Directory' } else { 'File' })
                        SizeBytes = $size; LastWriteTime = $mtime
                    }
                }
            }
        } catch {
            $listing += [pscustomobject]@{
                User = $User; Package = $family; Present = $true; InstallLocation = $install; Version = $version
                DataRoot = $pkgDir; RelativePath = '(listing failed)'; Type = 'Error'; SizeBytes = $null; LastWriteTime = $null
            }
        }
        if ($n -gt $max) {
            $listing += [pscustomobject]@{
                User = $User; Package = $family; Present = $true; InstallLocation = $install; Version = $version
                DataRoot = $pkgDir; RelativePath = "(truncated after $max entries)"; Type = 'Note'; SizeBytes = $null; LastWriteTime = $null
            }
        }
    }
    if (-not $listing) {
        $listing += [pscustomobject]@{
            User = $User; Package = $family; Present = $present; InstallLocation = $install; Version = $version
            DataRoot = $pkgDir; RelativePath = $(if ($present) { '(no user data folder)' } else { '(package not found)' })
            Type = 'Note'; SizeBytes = $null; LastWriteTime = $null
        }
    }
    $listing
}

function Invoke-CollectorBrowsers {
    $case = Get-BrowserCaseDir
    $work = Join-Path $case 'browsers\_work'
    New-Item -ItemType Directory -Path $work -Force | Out-Null
    $rawList = New-Object System.Collections.ArrayList
    $engine = Get-SqliteEngine
    $doRaw = $false
    if ($Global:WF -and $Global:WF.BrowserRawCopy) { $doRaw = $true }
    if (-not $engine) { $doRaw = $true }
    $skipHist = $false
    if ($Global:WF -and $Global:WF.SkipBrowserHistory) { $skipHist = $true }

    $statusNote = ''
    if ($engine) { $statusNote = "SQLite: $($engine.Kind) ($($engine.Path))" }
    else {
        $statusNote = 'SQLite: none - no sqlite3.exe in tools\, PSSQLite, or System.Data.SQLite. History/downloads/cookies/logins were not parsed. Raw DB copies (if any) are under browsers\raw\ for offline analysis. Place sqlite3.exe from https://www.sqlite.org/download.html in tools\ and re-run.'
        Write-Warning $statusNote
        Write-BrowserLog $statusNote
    }
    if ($skipHist) { $statusNote = ($statusNote + ' | -SkipBrowserHistory: history/downloads/cookies/logins/TypedURLs/WebCache not collected.') }
    $statusNote = ($statusNote + ' | IE/legacy Edge WebCacheV01.dat is raw-copied only (ESE, not parsed). Offline: NirSoft BrowsingHistoryView or ESEDatabaseView (not bundled).')

    $inventory = @()
    $bins = @(Get-InstalledBrowserBins)
    foreach ($b in $bins) {
        $inventory += [pscustomobject]@{
            Type = 'Binary'; User = $b.Scope; Browser = $b.Browser; Version = $b.Version; Path = $b.Path; LastModified = $null; DefaultBrowser = ''
        }
    }

    $defaults = @()
    if (Get-Command Get-UserHiveRoots -ErrorAction SilentlyContinue) {
        foreach ($h in @(Get-UserHiveRoots)) { $defaults += Get-DefaultBrowserForRoot $h.Root $h.User }
    } else {
        $defaults += Get-DefaultBrowserForRoot 'HKCU:' $env:USERNAME
    }
    foreach ($d in $defaults) {
        $inventory += [pscustomobject]@{
            Type = 'DefaultBrowser'; User = $d.User; Browser = $d.Browser; Version = ''; Path = ''; LastModified = $null; DefaultBrowser = $d.ProgId
        }
    }

    $profiles = @()
    $extensions = @()
    $settings = @()
    $history = @()
    $downloads = @()
    $searches = @()
    $cookies = @()
    $logins = @()
    $topSites = @()
    $autofill = @()

    foreach ($u in Get-UserHomeDirs) {
        $user = $u.Name
        $cprofs = @(Get-ChromiumProfilesForUser $user $u.FullName)
        $fprofs = @(Get-FirefoxProfilesForUser $user $u.FullName)
        foreach ($p in ($cprofs + $fprofs)) {
            $profiles += $p
            $inventory += [pscustomobject]@{
                Type = 'Profile'; User = $p.User; Browser = $p.Browser; Version = ''; Path = $p.Path; LastModified = $p.LastModified; DefaultBrowser = $(if ($p.PSObject.Properties['IsDefault'] -and $p.IsDefault) { 'Default profile' } else { $p.DisplayName })
            }
            if ($p.Engine -eq 'Chromium') {
                $extensions += @(Read-ChromiumExtensions $p)
                $settings += @(Read-ChromiumSettings $p)
                $db = Read-ChromiumHistoryDbs $p $engine $work $rawList $doRaw $skipHist
            } else {
                $extensions += @(Read-FirefoxExtensions $p)
                $settings += @(Read-FirefoxPrefs $p)
                $db = Read-FirefoxDbs $p $engine $work $rawList $doRaw $skipHist
            }
            $history += @($db.History)
            $downloads += @($db.Downloads)
            if ($db.ContainsKey('Searches')) { $searches += @($db.Searches) }
            $cookies += @($db.Cookies)
            $logins += @($db.Logins)
            if ($db.ContainsKey('TopSites')) { $topSites += @($db.TopSites) }
            if ($db.ContainsKey('AutofillCounts')) { $autofill += @($db.AutofillCounts) }
        }
    }

    $typed = @()
    $bhos = @()
    $ieExt = @()
    $legacy = @()
    $webcache = @()

    $ieVer = Get-IeVersionInfo
    if ($ieVer.ExePath -or $ieVer.SvcVersion -or $ieVer.Version) {
        $inventory += [pscustomobject]@{
            Type = 'Binary'; User = 'Machine'; Browser = 'Internet Explorer'
            Version = $(if ($ieVer.SvcVersion) { $ieVer.SvcVersion } else { $ieVer.ExeVersion })
            Path = $ieVer.ExePath; LastModified = $null; DefaultBrowser = $(if ($ieVer.Version) { "Version=$($ieVer.Version)" } else { '' })
        }
    }

    $hives = @()
    if (Get-Command Get-UserHiveRoots -ErrorAction SilentlyContinue) { $hives = @(Get-UserHiveRoots) }
    else { $hives = @([pscustomobject]@{ User = $env:USERNAME; Root = 'HKCU:'; SID = ''; Source = 'HKCU' }) }
    foreach ($h in $hives) {
        $settings += @(Read-IeSettingsFromHive $h.Root $h.User)
        if (-not $skipHist) { $typed += @(Read-TypedUrlsFromHive $h.Root $h.User) }
    }
    $bhos += @(Read-IeBhos)
    $ieExt += @(Read-IeExtensionsAndToolbars)

    foreach ($u in Get-UserHomeDirs) {
        $legacy += @(Get-LegacyEdgeInfo $u.Name $u.FullName)
        if (-not $skipHist) {
            $wc = Copy-WebCacheForUser $u.Name $u.FullName $rawList ($doRaw -or $true)
            # Always raw-copy WebCache when present (not parsed). -BrowserRawCopy also keeps Chromium/Firefox DBs.
            if ($wc.Present -or $wc.Error) { $webcache += $wc }
            if ($wc.Present) {
                $profiles += [pscustomobject]@{
                    User = $u.Name; Browser = 'IE/Legacy Edge'; Profile = 'WebCache'
                    DisplayName = 'WebCacheV01'; Path = $wc.Path; UserData = (Split-Path $wc.Path -Parent)
                    LastModified = $wc.LastWriteTime; Engine = 'ESE'
                }
                $inventory += [pscustomobject]@{
                    Type = 'Profile'; User = $u.Name; Browser = 'IE/Legacy Edge'; Version = ''
                    Path = $wc.Path; LastModified = $wc.LastWriteTime
                    DefaultBrowser = $(if ($wc.Locked) { 'WebCache locked' } else { $wc.CopyMethod })
                }
            }
        }
    }

    $policies = @(Read-BrowserPolicies)

    $status = @([pscustomobject]@{
        Engine = $(if ($engine) { $engine.Kind } else { 'None' })
        EnginePath = $(if ($engine) { $engine.Path } else { '' })
        BrowserDays = (Get-BrowserDays)
        HistoryLimit = (Get-BrowserHistoryLimit)
        SkipBrowserHistory = $skipHist
        RawCopy = $doRaw
        RawCopyCount = @($rawList).Count
        UsersScanned = @(Get-UserHomeDirs).Count
        Profiles = @($profiles).Count
        WebCachePresent = @($webcache | Where-Object { $_.Present }).Count
        WebCacheCopied = @($webcache | Where-Object { $_.SHA256 }).Count
        WebCacheLocked = @($webcache | Where-Object { $_.Locked }).Count
        Note = $statusNote
        Privacy = 'Parsed outputs never include cookie values, passwords, payment card data, or session tokens. Raw SQLite copies (fallback or -BrowserRawCopy) and raw WebCacheV01.dat copies may contain secrets or URLs with tokens and must be handled as sensitive evidence. IE/legacy Edge history inside WebCache is not parsed on-host.'
    })

    try { if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue } } catch {}

    @{
        Inventory = $inventory
        Profiles = $profiles
        Extensions = $extensions
        Policies = $policies
        Settings = $settings
        History = $history
        Downloads = $downloads
        Searches = $searches
        Cookies = $cookies
        Logins = $logins
        TopSites = $topSites
        AutofillCounts = $autofill
        RawCopies = @($rawList)
        TypedURLs = $typed
        BHOs = $bhos
        IeExtensions = $ieExt
        LegacyEdge = $legacy
        WebCache = $webcache
        Status = $status
    }
}
# ===== module: Defender.ps1 =====
function Invoke-CollectorDefender {
    $st = Get-MpComputerStatus -ErrorAction Stop | Select-Object AMServiceEnabled, AntivirusEnabled, RealTimeProtectionEnabled, BehaviorMonitorEnabled, IoavProtectionEnabled, IsTamperProtected, AntivirusSignatureLastUpdated, AMProductVersion, QuickScanEndTime, FullScanEndTime
    if (-not $st.RealTimeProtectionEnabled) { Add-Finding High 'Defender' 'RealTimeProtection' 'Real-time protection disabled' }
    if (-not $st.IsTamperProtected) { Add-Finding Medium 'Defender' 'TamperProtection' 'Tamper protection off' }
    $pref = Get-MpPreference -ErrorAction SilentlyContinue
    $ex = @()
    foreach ($t in 'ExclusionPath','ExclusionProcess','ExclusionExtension','ExclusionIpAddress') { foreach ($v in @($pref.$t)) { if ($v) {
        $ex += [pscustomobject]@{ Type = $t; Value = $v }
        if ($v -match 'N/A: Must be an administrator') { continue }
        Add-Finding Medium 'Defender' "$t" "Exclusion: $v" } } }
    $threats = @(); try { $threats = Get-MpThreatDetection -ErrorAction Stop | Select-Object DetectionID, ThreatID, InitialDetectionTime, ActionSuccess, Resources, ProcessName } catch {}
    foreach ($t in $threats) { Add-Finding High 'Defender' "Threat $($t.ThreatID)" "Detection at $($t.InitialDetectionTime): $($t.Resources -join ';')" }
    @{ Status = $st; Exclusions = $ex; Detections = $threats; ASRRules = ($pref | Select-Object AttackSurfaceReductionRules_Ids, AttackSurfaceReductionRules_Actions, EnableControlledFolderAccess, PUAProtection) }
}
# ===== module: Drivers.ps1 =====
function Invoke-CollectorDrivers {
    $signed = @{}; try { Get-CimInstance Win32_PnPSignedDriver | ForEach-Object { if ($_.DeviceName) { $signed[$_.DeviceName] = $_ } } } catch {}
    $drivers = foreach ($d in Get-CimInstance Win32_SystemDriver) {
        $path = Resolve-BinaryPath $d.PathName
        $sig = if ($Global:WF.Quick) { [pscustomobject]@{ SigStatus = 'Skipped(Quick)'; Signer = ''; SHA256 = '' } } else { Get-SigInfo $path }
        $o = [pscustomobject]@{ Name = $d.Name; DisplayName = $d.DisplayName; State = $d.State; StartMode = $d.StartMode; Path = $path; SigStatus = $sig.SigStatus; Signer = $sig.Signer; SHA256 = $sig.SHA256 }
        if ($d.State -eq 'Running' -and $sig.SigStatus -and $sig.SigStatus -notin 'Valid','Skipped(Quick)') { Add-Finding High 'Drivers' $d.Name "Running driver not validly signed ($($sig.SigStatus)): $path" }
        if (Test-SuspiciousPath $path) { Add-Finding High 'Drivers' $d.Name "Driver in unusual path: $path" }
        $o
    }
    $pnp = $signed.Values | Select-Object DeviceName, DriverVersion, DriverProviderName, Signer, IsSigned, InfName, DriverDate
    foreach ($p in $pnp | Where-Object { $_.IsSigned -eq $false }) { Add-Finding Medium 'Drivers' $p.DeviceName 'PnP driver reported unsigned' }
    @{ SystemDrivers = $drivers; PnPSignedDrivers = $pnp }
}
# ===== module: EventLogs.ps1 =====
function Invoke-CollectorEventLogs {
    $days = if ($Global:WF.Quick) { 1 } else { 7 }; $max = if ($Global:WF.Quick) { 200 } else { 2000 }
    $start = (Get-Date).AddDays(-$days)
    $queries = @(
        @{ Name = 'Logon4624'; Log = 'Security'; Id = 4624 }, @{ Name = 'FailedLogon4625'; Log = 'Security'; Id = 4625 },
        @{ Name = 'ProcessCreate4688'; Log = 'Security'; Id = 4688 }, @{ Name = 'UserCreated4720'; Log = 'Security'; Id = 4720 },
        @{ Name = 'LogCleared1102'; Log = 'Security'; Id = 1102 }, @{ Name = 'ServiceInstall7045'; Log = 'System'; Id = 7045 },
        @{ Name = 'LogCleared104'; Log = 'System'; Id = 104 },
        @{ Name = 'PSScriptBlock4104'; Log = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104 }
    )
    $res = @{}
    foreach ($q in $queries) {
        $ev = @()
        try { $ev = Get-WinEvent -FilterHashtable @{ LogName = $q.Log; Id = $q.Id; StartTime = $start } -MaxEvents $max -ErrorAction Stop | ForEach-Object {
            $x = [xml]$_.ToXml(); $d = [ordered]@{ TimeCreated = $_.TimeCreated; Id = $_.Id; Machine = $_.MachineName }
            foreach ($n in $x.Event.EventData.Data) { if ($n.Name) { $d[$n.Name] = [string]$n.'#text' } }
            if ($q.Id -eq 4104 -and $d.ScriptBlockText -and $d.ScriptBlockText.Length -gt 2000) { $d.ScriptBlockText = $d.ScriptBlockText.Substring(0, 2000) + '...[truncated]' }
            [pscustomobject]$d } } catch { if ($_.Exception.Message -notmatch 'No events were found') { Write-Log "EventLogs $($q.Name): $($_.Exception.Message)" } }
        $res[$q.Name] = $ev
    }
    if (@($res.LogCleared1102).Count + @($res.LogCleared104).Count) { Add-Finding High 'EventLogs' 'Log cleared' "Event log cleared $(@($res.LogCleared1102).Count + @($res.LogCleared104).Count) time(s) in last $days days" }
    $fails = @($res.FailedLogon4625)
    if ($fails.Count -ge 20) { $top = $fails | Group-Object TargetUserName | Sort-Object Count -Descending | Select-Object -First 3 | ForEach-Object { "$($_.Name)=$($_.Count)" }; Add-Finding Medium 'EventLogs' 'Failed logons' "$($fails.Count) failed logons ($($top -join ', '))" }
    foreach ($u in @($res.UserCreated4720)) { Add-Finding Medium 'EventLogs' "User $($u.TargetUserName)" "Account created $($u.TimeCreated) by $($u.SubjectUserName)" }
    foreach ($s in @($res.ServiceInstall7045)) { if ($s.ImagePath -and ((Test-LOLBinCmd $s.ImagePath) -or (Test-SuspiciousPath $s.ImagePath))) { Add-Finding High 'EventLogs' "Service $($s.ServiceName)" "Suspicious service install: $($s.ImagePath)" } }
    foreach ($b in @($res.PSScriptBlock4104)) { if ($b.ScriptBlockText -match '(?i)invoke-mimikatz|downloadstring|frombase64string|invoke-expression|iex\s*\(|amsiutils|net\.webclient|-bxor') { Add-Finding Medium 'EventLogs' "4104 @ $($b.TimeCreated)" ('Suspicious script block: ' + $b.ScriptBlockText.Substring(0, [Math]::Min(150, $b.ScriptBlockText.Length))); } }
    foreach ($l in @($res.Logon4624)) { if ($l.LogonType -eq '10') { Add-Finding Low 'EventLogs' "RDP logon $($l.TargetUserName)" "From $($l.IpAddress) at $($l.TimeCreated)" } }
    if (-not $Global:WF.IsAdmin) { Write-Log 'EventLogs: Security log requires admin; results partial.' }
    $res
}
# ===== module: Firewall.ps1 =====
function Invoke-CollectorFirewall {
    $prof = Get-NetFirewallProfile -ErrorAction Stop | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction, LogAllowed, LogBlocked, LogFileName
    foreach ($p in $prof) { if (-not $p.Enabled -or [string]$p.Enabled -eq 'False') { Add-Finding High 'Firewall' $p.Name 'Firewall profile disabled' } }
    $rules = @()
    if (-not $Global:WF.Quick) {
        $rules = Get-NetFirewallRule -Enabled True -Direction Inbound -Action Allow -ErrorAction SilentlyContinue | Where-Object { $_.Group -eq $null -or $_.Group -eq '' } | ForEach-Object {
            $app = ($_ | Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue).Program; $pf = $_ | Get-NetFirewallPortFilter -ErrorAction SilentlyContinue
            [pscustomobject]@{ Name = $_.DisplayName; Profile = [string]$_.Profile; Program = $app; Protocol = $pf.Protocol; LocalPort = ($pf.LocalPort -join ',') } }
    }
    @{ Profiles = $prof; CustomInboundAllowRules = $rules }
}
# ===== module: MemoryCapture.ps1 =====
# Memory acquisition via external tool in .\tools (PowerShell cannot read physical RAM itself).
function Get-MemoryAdjacentInfo {
    $pf = @(Get-CimInstance Win32_PageFileUsage -ErrorAction SilentlyContinue | Select-Object Name, AllocatedBaseSize, CurrentUsage, PeakUsage, TempPageFile)
    $files = foreach ($n in 'pagefile.sys', 'hiberfil.sys', 'swapfile.sys') {
        $p = Join-Path "$env:SystemDrive\" $n
        $i = Get-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue
        [pscustomobject]@{ File = $p; Present = [bool]$i; SizeMB = $(if ($i) { [math]::Round($i.Length / 1MB, 1) }); Modified = $(if ($i) { $i.LastWriteTime }) }
    }
    $hib = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Power' -ErrorAction SilentlyContinue).HibernateEnabled
    $mm = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management' -ErrorAction SilentlyContinue
    $cfg = [pscustomobject]@{ HibernateEnabled = $hib; ClearPageFileAtShutdown = $mm.ClearPageFileAtShutdown; PagingFiles = ($mm.PagingFiles -join ';') }
    @{ PageFileUsage = $pf; MemoryFiles = $files; MemoryConfig = $cfg }
}
function Invoke-CollectorMemoryCapture {
    param([string]$OutDir, [string]$ToolsDir, [string[]]$ProcessDumps)
    $log = @()
    $os = Get-CimInstance Win32_OperatingSystem
    $ramBytes = [int64](Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory
    $drive = (Resolve-Path $OutDir).Path.Substring(0, 2)
    $free = [int64]((Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$drive'").FreeSpace)
    $res = Get-MemoryAdjacentInfo
    $memDir = Join-Path $OutDir 'memory'; New-Item -ItemType Directory -Path $memDir -Force | Out-Null
    $tool = $null
    $cands = @(Get-ChildItem -Path $ToolsDir -Recurse -File -Include *.exe -ErrorAction SilentlyContinue)
    foreach ($pat in '(?i)winpmem', '(?i)^dumpit', '(?i)magnet|^mrc') { $tool = $cands | Where-Object { $_.Name -match $pat } | Select-Object -First 1; if ($tool) { break } }
    $info = [ordered]@{ Tool = ''; ToolVersion = ''; ToolSHA256 = ''; Image = ''; ImageSizeMB = $null; ImageSHA256 = ''; RAM_GB = [math]::Round($ramBytes / 1GB, 2); FreeSpace_GB = [math]::Round($free / 1GB, 2); Started = ''; Finished = ''; ExitCode = $null; Status = '' }
    if (-not $Global:WF.IsAdmin) { $info.Status = 'Skipped: memory acquisition requires Administrator' }
    elseif (-not $tool) { $info.Status = "Skipped: no acquisition tool found in $ToolsDir (see README / docs\RTR.md - WinPmem)"; Write-Warning $info.Status }
    elseif ($free -lt ($ramBytes * 1.1)) { $info.Status = "Skipped: insufficient free space on $drive ($($info.FreeSpace_GB) GB free, RAM $($info.RAM_GB) GB)"; Write-Warning $info.Status }
    else {
        $info.Tool = $tool.FullName; $info.ToolVersion = $tool.VersionInfo.FileVersion; $info.ToolSHA256 = (Get-FileHash -LiteralPath $tool.FullName).Hash
        $img = Join-Path $memDir ("{0}_mem.raw" -f $env:COMPUTERNAME); $info.Image = $img
        if ($tool.Name -match '(?i)go-winpmem') { $args2 = @('acquire', "`"$img`"") }
        elseif ($tool.Name -match '(?i)winpmem') { $args2 = @("`"$img`"") }
        elseif ($tool.Name -match '(?i)dumpit') { $img = [IO.Path]::ChangeExtension($img, '.dmp'); $info.Image = $img; $args2 = @('/OUTPUT', "`"$img`"", '/QUIET') }
        else { $args2 = @('/accepteula', '/go', '/silent'); Write-Warning 'Magnet RAM Capture CLI is best-effort; image may be written to the tool folder.' }
        Write-Status "Acquiring memory with $($tool.Name) -> $img (this can take several minutes)" Yellow
        $info.Started = (Get-Date).ToString('o')
        try { $p = Start-Process -FilePath $tool.FullName -ArgumentList $args2 -WorkingDirectory $memDir -Wait -PassThru -NoNewWindow -RedirectStandardOutput (Join-Path $memDir 'tool_stdout.txt') -RedirectStandardError (Join-Path $memDir 'tool_stderr.txt'); $info.ExitCode = $p.ExitCode } catch { $info.Status = "Error: $($_.Exception.Message)" }
        $info.Finished = (Get-Date).ToString('o')
        if (-not (Test-Path -LiteralPath $img)) { $alt = Get-ChildItem $memDir, $tool.DirectoryName -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -match '(?i)\.(raw|dmp|mem|aff4)$' -and $_.LastWriteTime -gt [datetime]$info.Started } | Select-Object -First 1; if ($alt) { $img = $alt.FullName; $info.Image = $img } }
        if (Test-Path -LiteralPath $img) {
            Write-Status 'Hashing memory image (SHA256)...'
            $info.ImageSizeMB = [math]::Round((Get-Item -LiteralPath $img).Length / 1MB, 1); $info.ImageSHA256 = (Get-FileHash -LiteralPath $img -Algorithm SHA256).Hash
            if (-not $info.Status) { $info.Status = 'OK' }
        } elseif (-not $info.Status) { $info.Status = "Error: image not produced (exit $($info.ExitCode))" }
    }
    Write-Log "MemoryCapture: $($info.Status) Tool=$($info.Tool) Ver=$($info.ToolVersion)"
    $res.Acquisition = [pscustomobject]$info
    # Optional process dumps - only via Sysinternals procdump (no comsvcs/rundll32 MiniDump: AV-flagged)
    if ($ProcessDumps) {
        $pd = $cands | Where-Object { $_.Name -match '^(?i)procdump64?\.exe$' } | Sort-Object Name -Descending | Select-Object -First 1
        $dumps = @()
        if (-not $pd) { Write-Warning 'ProcessDumps requested but procdump.exe not found in tools\ - skipped.' }
        else {
            $dd = Join-Path $memDir 'procdumps'; New-Item -ItemType Directory $dd -Force | Out-Null
            foreach ($t in $ProcessDumps) {
                $pids = if ($t -match '^\d+$') { @([int]$t) } else { @(Get-Process -Name ($t -replace '\.exe$', '') -ErrorAction SilentlyContinue | ForEach-Object Id) }
                foreach ($id in $pids) {
                    $before = @(Get-ChildItem $dd -File | ForEach-Object FullName)
                    $p = Start-Process $pd.FullName -ArgumentList '-accepteula', '-ma', $id, "`"$dd`"" -Wait -PassThru -NoNewWindow -RedirectStandardOutput (Join-Path $dd "procdump_$id.log") -RedirectStandardError (Join-Path $dd "procdump_$id.err")
                    $new = Get-ChildItem $dd -File | Where-Object { $before -notcontains $_.FullName }
                    foreach ($n in $new) { $dumps += [pscustomobject]@{ Target = $t; PID = $id; File = $n.Name; SizeMB = [math]::Round($n.Length / 1MB, 1); SHA256 = (Get-FileHash -LiteralPath $n.FullName).Hash; ExitCode = $p.ExitCode } }
                    if (-not $new) { $dumps += [pscustomobject]@{ Target = $t; PID = $id; File = ''; SizeMB = 0; SHA256 = ''; ExitCode = $p.ExitCode } }
                }
            }
        }
        $res.ProcessDumps = $dumps
    }
    $res
}
# ===== module: Network.ps1 =====
function Invoke-CollectorNetwork {
    $pn = @{}; Get-Process -ErrorAction SilentlyContinue | ForEach-Object { $pn[$_.Id] = $_.ProcessName }
    $tcp = Get-NetTCPConnection -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Proto = 'TCP'; LocalAddress = $_.LocalAddress; LocalPort = $_.LocalPort; RemoteAddress = $_.RemoteAddress; RemotePort = $_.RemotePort; State = [string]$_.State; PID = $_.OwningProcess; Process = $pn[[int]$_.OwningProcess]; Created = $_.CreationTime } }
    $udp = Get-NetUDPEndpoint -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Proto = 'UDP'; LocalAddress = $_.LocalAddress; LocalPort = $_.LocalPort; PID = $_.OwningProcess; Process = $pn[[int]$_.OwningProcess] } }
    $listen = $tcp | Where-Object State -eq 'Listen'
    foreach ($c in $tcp | Where-Object { $_.State -eq 'Established' -and $_.RemotePort -in 4444, 1337, 31337, 6667, 5555, 8888 }) { Add-Finding Medium 'Network' "$($c.Process) -> $($c.RemoteAddress):$($c.RemotePort)" 'Connection to commonly-abused port' }
    foreach ($c in $tcp | Where-Object { $_.State -eq 'Established' -and $_.Process -match '^(?i)(powershell|pwsh|rundll32|regsvr32|mshta|wscript|cscript|cmd)$' }) { Add-Finding High 'Network' "$($c.Process) ($($c.PID))" "Scripting/LOLBin with outbound connection to $($c.RemoteAddress):$($c.RemotePort)" }
    $dns = @(); try { $dns = Get-DnsClientCache -ErrorAction Stop | Select-Object Entry, RecordName, Type, Status, TimeToLive, Data } catch {}
    $arp = Get-NetNeighbor -ErrorAction SilentlyContinue | Where-Object State -ne 'Unreachable' | Select-Object InterfaceAlias, IPAddress, LinkLayerAddress, State
    $ip = Get-NetIPConfiguration -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Interface = $_.InterfaceAlias; IPv4 = ($_.IPv4Address.IPAddress -join ','); Gateway = ($_.IPv4DefaultGateway.NextHop -join ','); DNS = ($_.DNSServer.ServerAddresses -join ',') } }
    $hostsFile = "$env:SystemRoot\System32\drivers\etc\hosts"
    $hosts = Get-Content $hostsFile -ErrorAction SilentlyContinue | Where-Object { $_ -match '\S' -and $_ -notmatch '^\s*#' } | ForEach-Object { [pscustomobject]@{ Entry = $_.Trim() } }
    foreach ($h in $hosts) { if ($h.Entry -notmatch '(?i)localhost') { Add-Finding Medium 'Network' 'hosts file' "Custom entry: $($h.Entry)" } }
    $proxy = foreach ($h in Get-UserHiveRoots) { $p = Get-ItemProperty "$($h.Root)\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ErrorAction SilentlyContinue; if ($p) { [pscustomobject]@{ User = $h.User; ProxyEnable = $p.ProxyEnable; ProxyServer = $p.ProxyServer; AutoConfigURL = $p.AutoConfigURL } } }
    @{ TCP = $tcp; UDP = $udp; Listening = $listen; DNSCache = $dns; ARP = $arp; IPConfig = $ip; HostsFile = $hosts; Proxy = $proxy }
}
# ===== module: Prefetch.ps1 =====
function Invoke-CollectorPrefetch {
    $pf = Get-ChildItem "$env:SystemRoot\Prefetch" -Filter *.pf -ErrorAction Stop | Sort-Object LastWriteTime -Descending | Select-Object @{n = 'Executable'; e = { ($_.Name -replace '-[0-9A-F]{8}\.pf$', '') } }, Name, CreationTime, LastWriteTime, Length
    foreach ($p in $pf) { if ($p.Executable -match '^(?i)(MIMIKATZ|PSEXEC|PSEXESVC|PROCDUMP|NC|NC64|RCLONE|ADFIND|LAZAGNE|SHARPHOUND|WCE)\.EXE$') { Add-Finding High 'Prefetch' $p.Executable "Known offensive/dual-use tool executed (last $($p.LastWriteTime))" } }
    @{ Prefetch = $pf }
}
# ===== module: Processes.ps1 =====
function Invoke-CollectorProcesses {
    $cache = @{}
    $procs = Get-CimInstance Win32_Process
    $byId = @{}; foreach ($p in $procs) { $byId[[int]$p.ProcessId] = $p }
    $out = foreach ($p in $procs) {
        $path = $p.ExecutablePath
        if ($path -and -not $cache.ContainsKey($path)) { $cache[$path] = if ($Global:WF.Quick) { [pscustomobject]@{ SigStatus = ''; Signer = ''; SHA256 = '' } } else { Get-SigInfo $path } }
        $sig = if ($path) { $cache[$path] } else { $null }
        $owner = ''; try { $o = Invoke-CimMethod -InputObject $p -MethodName GetOwner -ErrorAction Stop; if ($o.User) { $owner = "$($o.Domain)\$($o.User)" } } catch {}
        $parent = $byId[[int]$p.ParentProcessId]
        $o2 = [pscustomobject]@{ PID = $p.ProcessId; PPID = $p.ParentProcessId; Parent = $(if ($parent) { $parent.Name }); Name = $p.Name; Path = $path; CommandLine = $p.CommandLine; Owner = $owner; Created = $p.CreationDate; SigStatus = $(if ($sig) { $sig.SigStatus }); Signer = $(if ($sig) { $sig.Signer }); SHA256 = $(if ($sig) { $sig.SHA256 }) }
        if (Test-LOLBinCmd $p.CommandLine) { Add-Finding High 'Processes' "$($p.Name) ($($p.ProcessId))" "Suspicious command line: $($p.CommandLine)" }
        if (Test-SuspiciousPath $path) { Add-Finding Medium 'Processes' "$($p.Name) ($($p.ProcessId))" "Running from user-writable path: $path" }
        if ($sig -and $sig.SigStatus -and $sig.SigStatus -ne 'Valid') { Add-Finding Low 'Processes' "$($p.Name) ($($p.ProcessId))" "Not validly signed ($($sig.SigStatus)): $path" }
        if ($p.Name -match '^(?i)(svchost|lsass|csrss|winlogon|services|smss)\.exe$' -and $path -and $path -notmatch '(?i)^C:\\Windows\\System32\\') { Add-Finding High 'Processes' $p.Name "System process name from wrong path: $path" }
        if ($parent -and $parent.Name -match '(?i)^(winword|excel|powerpnt|outlook|msedge|chrome|firefox)\.exe$' -and $p.Name -match '(?i)^(cmd|powershell|pwsh|wscript|cscript|mshta|rundll32)\.exe$') { Add-Finding High 'Processes' $p.Name "Spawned by $($parent.Name)" }
        $o2
    }
    @{ Processes = $out }
}
# ===== module: PSHistory.ps1 =====
function Invoke-CollectorPSHistory {
    $out = foreach ($u in Get-ChildItem "$env:SystemDrive\Users" -Directory -ErrorAction SilentlyContinue) {
        $f = Join-Path $u.FullName 'AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt'
        if (Test-Path -LiteralPath $f) { $n = 0; Get-Content -LiteralPath $f -ErrorAction SilentlyContinue | ForEach-Object { $n++
            if ((Test-LOLBinCmd $_) -or $_ -match '(?i)downloadstring|invoke-webrequest.*\|\s*iex|set-mppreference|add-mppreference|bypass|mimikatz|vssadmin|wevtutil\s+cl|Clear-EventLog') { Add-Finding Medium 'PSHistory' "$($u.Name):$n" $_ }
            [pscustomobject]@{ User = $u.Name; Line = $n; Command = $_ } } }
    }
    @{ History = $out }
}
# ===== module: RecentFiles.ps1 =====
function Invoke-CollectorRecentFiles {
    $lim = if ($Global:WF.Quick) { 50 } else { 500 }
    $sh = $null; try { $sh = New-Object -ComObject WScript.Shell } catch {}
    $recent = foreach ($u in Get-ChildItem "$env:SystemDrive\Users" -Directory -ErrorAction SilentlyContinue) {
        Get-ChildItem (Join-Path $u.FullName 'AppData\Roaming\Microsoft\Windows\Recent') -Filter *.lnk -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First $lim | ForEach-Object {
            $t = ''; if ($sh) { try { $t = $sh.CreateShortcut($_.FullName).TargetPath } catch {} }
            [pscustomobject]@{ User = $u.Name; Link = $_.Name; Target = $t; Accessed = $_.LastWriteTime } }
    }
    $run = @(); $typed = @()
    foreach ($h in Get-UserHiveRoots) {
        foreach ($v in Get-RegValues "$($h.Root)\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU") { if ($v.Name -ne 'MRUList') { $run += [pscustomobject]@{ User = $h.User; Name = $v.Name; Value = $v.Value } } }
        foreach ($v in Get-RegValues "$($h.Root)\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths") { $typed += [pscustomobject]@{ User = $h.User; Name = $v.Name; Value = $v.Value } }
    }
    $since = (Get-Date).AddDays(-7)
    $dl = foreach ($u in Get-ChildItem "$env:SystemDrive\Users" -Directory -ErrorAction SilentlyContinue) {
        foreach ($f in 'Downloads','Desktop') { Get-ChildItem (Join-Path $u.FullName $f) -File -Force -ErrorAction SilentlyContinue | Where-Object LastWriteTime -gt $since | ForEach-Object {
            $zone = ''; try { $zone = (Get-Content -LiteralPath $_.FullName -Stream Zone.Identifier -ErrorAction Stop) -join ' ' } catch {}
            [pscustomobject]@{ User = $u.Name; Folder = $f; File = $_.Name; Size = $_.Length; Modified = $_.LastWriteTime; ZoneId = $zone } } }
    }
    @{ RecentLnk = $recent; RunMRU = $run; TypedPaths = $typed; RecentDownloadsDesktop = $dl }
}
# ===== module: RegistryPersistence.ps1 =====
function Invoke-CollectorRegistryPersistence {
    $out = @()
    $runKeys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run')
    # Per-user hives (logged-on users via HKU\<SID>, logged-off users via -LoadUserHives copies)
    foreach ($h in Get-UserHiveRoots) {
        foreach ($sub in 'SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce', 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run') { $runKeys += "$($h.Root)\$sub" }
        foreach ($v in Get-RegValues "$($h.Root)\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows" | Where-Object { $_.Name -in 'Load', 'Run' -and $_.Value }) {
            $v | Add-Member NoteProperty Type 'UserWindowsLoad'; $out += $v; Add-Finding Medium 'Registry' "$($h.User) Windows\$($v.Name)" $v.Value }
        foreach ($v in Get-RegValues "$($h.Root)\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" | Where-Object { $_.Name -eq 'Shell' -and $_.Value }) {
            $v | Add-Member NoteProperty Type 'UserWinlogonShell'; $out += $v; Add-Finding High 'Registry' "$($h.User) Winlogon\Shell" $v.Value }
    }
    foreach ($k in ($runKeys | Select-Object -Unique)) { foreach ($v in Get-RegValues $k) {
        $v | Add-Member NoteProperty Type 'Run' ; $out += $v
        $bin = Resolve-BinaryPath $v.Value
        if (Test-LOLBinCmd $v.Value) { Add-Finding High 'Registry' "$k\$($v.Name)" "LOLBin/encoded command: $($v.Value)" }
        elseif (Test-SuspiciousPath $bin) { Add-Finding Medium 'Registry' "$k\$($v.Name)" "Autorun from user-writable path: $bin" }
    } }
    $wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    foreach ($v in Get-RegValues $wl | Where-Object { $_.Name -in 'Shell','Userinit','Taskman','AppSetup','VMApplet' }) {
        $v | Add-Member NoteProperty Type 'Winlogon'; $out += $v
        if ($v.Name -eq 'Shell' -and $v.Value -notmatch '^(?i)explorer\.exe,?$') { Add-Finding High 'Registry' 'Winlogon\Shell' "Non-default shell: $($v.Value)" }
        if ($v.Name -eq 'Userinit' -and $v.Value -notmatch '^(?i)C:\\Windows\\system32\\userinit\.exe,?$') { Add-Finding High 'Registry' 'Winlogon\Userinit' "Non-default Userinit: $($v.Value)" }
    }
    foreach ($base in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options') {
        foreach ($sk in Get-ChildItem $base -ErrorAction SilentlyContinue) {
            $p = Get-ItemProperty $sk.PSPath -ErrorAction SilentlyContinue
            if ($p.Debugger -or $p.GlobalFlag) {
                $out += [pscustomobject]@{ Key = $sk.Name; Name = 'Debugger/GlobalFlag'; Value = "$($p.Debugger) $($p.GlobalFlag)"; Type = 'IFEO' }
                if ($p.Debugger) { Add-Finding High 'Registry' "IFEO\$($sk.PSChildName)" "Debugger set: $($p.Debugger)" }
            }
        }
    }
    foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows') {
        foreach ($v in Get-RegValues $k | Where-Object { $_.Name -in 'AppInit_DLLs','LoadAppInit_DLLs' }) { $v | Add-Member NoteProperty Type 'AppInit'; $out += $v
            if ($v.Name -eq 'AppInit_DLLs' -and $v.Value.Trim()) { Add-Finding High 'Registry' 'AppInit_DLLs' $v.Value } }
    }
    foreach ($v in Get-RegValues 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' | Where-Object { $_.Name -in 'Authentication Packages','Notification Packages','Security Packages','RunAsPPL','LmCompatibilityLevel','DisableRestrictedAdmin' }) { $v | Add-Member NoteProperty Type 'LSA'; $out += $v }
    foreach ($v in Get-RegValues 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest') { $v | Add-Member NoteProperty Type 'WDigest'; $out += $v; if ($v.Name -eq 'UseLogonCredential' -and $v.Value -eq '1') { Add-Finding High 'Registry' 'WDigest' 'UseLogonCredential=1 (cleartext creds in memory)' } }
    foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellServiceObjectDelayLoad','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects') {
        foreach ($v in Get-RegValues $k) { $v | Add-Member NoteProperty Type 'ShellExt'; $out += $v }
        foreach ($sk in Get-ChildItem $k -ErrorAction SilentlyContinue) { $out += [pscustomobject]@{ Key = $k; Name = $sk.PSChildName; Value = ''; Type = 'ShellExt' } }
    }
    # Service registry ImagePath / ServiceDll
    $svc = foreach ($sk in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue) {
        $p = Get-ItemProperty $sk.PSPath -ErrorAction SilentlyContinue
        $dll = (Get-ItemProperty (Join-Path $sk.PSPath 'Parameters') -ErrorAction SilentlyContinue).ServiceDll
        if ($p.ImagePath -or $dll) { [pscustomobject]@{ Service = $sk.PSChildName; ImagePath = $p.ImagePath; ServiceDll = $dll; Start = $p.Start; Type = $p.Type } }
    }
    $out = $out | Select-Object Type, Key, Name, Value
    @{ Autoruns = $out; ServiceRegistry = $svc; UserHivesScanned = (Get-UserHiveRoots | Select-Object User, SID, Source, Root) }
}
# ===== module: ScheduledTasks.ps1 =====
function Invoke-CollectorScheduledTasks {
    $out = foreach ($t in Get-ScheduledTask -ErrorAction SilentlyContinue) {
        $info = $null; try { $info = $t | Get-ScheduledTaskInfo -ErrorAction Stop } catch {}
        $acts = @($t.Actions | ForEach-Object { if ($_.Execute) { "$($_.Execute) $($_.Arguments)".Trim() } elseif ($_.ClassId) { "COM:$($_.ClassId)" } }) -join ' | '
        $nonMs = ($t.TaskPath -notlike '\Microsoft\*') -or ($t.Author -and $t.Author -notmatch '(?i)microsoft')
        if ($t.TaskPath -like '\Microsoft\*' -and $t.Author -and $t.Author -notmatch '(?i)microsoft|^\$\(@') { $nonMs = $true }
        if ($t.TaskPath -like '\Microsoft\*' -and -not $t.Author) { $nonMs = $false }
        if (Test-LOLBinCmd $acts) { Add-Finding High 'ScheduledTasks' "$($t.TaskPath)$($t.TaskName)" "Suspicious action: $acts" }
        elseif (Test-SuspiciousPath (Resolve-BinaryPath (($t.Actions | Select-Object -First 1).Execute))) { Add-Finding Medium 'ScheduledTasks' "$($t.TaskPath)$($t.TaskName)" "Runs from user-writable path: $acts" }
        if ($t.Settings.Hidden -and $nonMs) { Add-Finding Medium 'ScheduledTasks' "$($t.TaskPath)$($t.TaskName)" 'Hidden non-Microsoft task' }
        [pscustomobject]@{ TaskPath = $t.TaskPath; TaskName = $t.TaskName; State = [string]$t.State; Author = $t.Author; RegistrationDate = $t.Date; RunAs = $t.Principal.UserId; RunLevel = [string]$t.Principal.RunLevel; Hidden = $t.Settings.Hidden; Actions = $acts; Triggers = (@($t.Triggers | ForEach-Object { $_.CimClass.CimClassName -replace 'MSFT_Task', '' }) -join ','); LastRun = $(if ($info) { $info.LastRunTime }); NextRun = $(if ($info) { $info.NextRunTime }); LastResult = $(if ($info) { $info.LastTaskResult }); NonMicrosoft = $nonMs }
    }
    @{ Tasks = $out; NonMicrosoft = ($out | Where-Object NonMicrosoft) }
}
# ===== module: Services.ps1 =====
function Invoke-CollectorServices {
    $out = foreach ($s in Get-CimInstance Win32_Service) {
        $path = Resolve-BinaryPath $s.PathName
        $sig = if ($Global:WF.Quick) { [pscustomobject]@{ SigStatus = ''; Signer = ''; SHA256 = '' } } else { Get-SigInfo $path }
        $isMs = $sig.Signer -match 'O=Microsoft'
        $unquoted = ($s.PathName -and $s.PathName -notmatch '^"' -and $path -match '\s' -and $path -notmatch '(?i)^C:\\Windows\\')
        if ($unquoted) { Add-Finding Medium 'Services' $s.Name "Unquoted service path with spaces: $($s.PathName)" }
        if (Test-SuspiciousPath $path) { Add-Finding High 'Services' $s.Name "Service binary in user-writable path: $path" }
        if (Test-LOLBinCmd $s.PathName) { Add-Finding High 'Services' $s.Name "Suspicious service command: $($s.PathName)" }
        if (-not $Global:WF.Quick -and $path -and -not (Test-Path -LiteralPath $path -ErrorAction SilentlyContinue)) { Add-Finding Low 'Services' $s.Name "Service binary missing: $path" }
        if (-not $Global:WF.Quick -and $sig.SigStatus -and $sig.SigStatus -ne 'Valid' -and $s.State -eq 'Running') { Add-Finding Medium 'Services' $s.Name "Running service binary not validly signed ($($sig.SigStatus))" }
        [pscustomobject]@{ Name = $s.Name; DisplayName = $s.DisplayName; State = $s.State; StartMode = $s.StartMode; StartName = $s.StartName; PathName = $s.PathName; Binary = $path; NonMicrosoft = -not $isMs; UnquotedPath = $unquoted; SigStatus = $sig.SigStatus; Signer = $sig.Signer; SHA256 = $sig.SHA256 }
    }
    @{ Services = $out; NonMicrosoft = ($out | Where-Object { $_.NonMicrosoft -and $_.Binary }) }
}
# ===== module: Shares.ps1 =====
function Invoke-CollectorShares {
    $sh = Get-CimInstance Win32_Share -ErrorAction Stop | Select-Object Name, Path, Description, Type
    foreach ($s in $sh | Where-Object { $_.Name -notmatch '\$$' }) { Add-Finding Low 'Shares' $s.Name "Non-admin share: $($s.Path)" }
    $mapped = Get-CimInstance Win32_MappedLogicalDisk -ErrorAction SilentlyContinue | Select-Object Name, ProviderName
    $smb = @(); try { $smb = Get-SmbSession -ErrorAction Stop | Select-Object ClientComputerName, ClientUserName, NumOpens, SecondsExists } catch {}
    $smb1 = $null; try { $smb1 = (Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol; if ($smb1) { Add-Finding Medium 'Shares' 'SMBv1' 'SMBv1 server protocol enabled' } } catch {}
    @{ Shares = $sh; MappedDrives = $mapped; SmbSessions = $smb }
}
# ===== module: StartupFolders.ps1 =====
function Invoke-CollectorStartupFolders {
    $dirs = @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp")
    $dirs += Get-ChildItem "$env:SystemDrive\Users" -Directory -ErrorAction SilentlyContinue | ForEach-Object { Join-Path $_.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup' }
    $sh = $null; try { $sh = New-Object -ComObject WScript.Shell } catch {}
    $out = foreach ($d in $dirs) { Get-ChildItem -LiteralPath $d -Force -File -ErrorAction SilentlyContinue | Where-Object Name -ne 'desktop.ini' | ForEach-Object {
        $target = ''; if ($_.Extension -eq '.lnk' -and $sh) { try { $l = $sh.CreateShortcut($_.FullName); $target = "$($l.TargetPath) $($l.Arguments)".Trim() } catch {} }
        if ($_.Extension -match '(?i)\.(bat|cmd|vbs|js|ps1|hta|exe|scr)$' -or (Test-LOLBinCmd $target)) { Add-Finding Medium 'StartupFolders' $_.FullName "Script/executable in Startup folder $target" }
        $h = ''; try { $h = (Get-FileHash -LiteralPath $_.FullName -ErrorAction Stop).Hash } catch {}
        [pscustomobject]@{ Folder = $d; File = $_.Name; Target = $target; Created = $_.CreationTime; Modified = $_.LastWriteTime; SHA256 = $h } } }
    @{ Items = $out }
}
# ===== module: SystemInfo.ps1 =====
function Invoke-CollectorSystemInfo {
    $os = Get-CimInstance Win32_OperatingSystem; $cs = Get-CimInstance Win32_ComputerSystem; $bios = Get-CimInstance Win32_BIOS
    $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
    $sb = $null; try { $sb = Confirm-SecureBootUEFI -ErrorAction Stop } catch { $sb = 'Unknown/NotAdmin/Legacy' }
    $tpm = $null; try { $tpm = Get-CimInstance -Namespace root\cimv2\Security\MicrosoftTpm -ClassName Win32_Tpm -ErrorAction Stop } catch {}
    $info = [pscustomobject]@{
        ComputerName = $env:COMPUTERNAME; Domain = $cs.Domain; Manufacturer = $cs.Manufacturer; Model = $cs.Model
        OS = $os.Caption; Version = $os.Version; DisplayVersion = $cv.DisplayVersion; Build = "$($cv.CurrentBuild).$($cv.UBR)"
        InstallDate = $os.InstallDate; LastBoot = $os.LastBootUpTime; UptimeHours = [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalHours, 1)
        TimeZone = (Get-TimeZone).Id; CollectedAtUTC = (Get-Date).ToUniversalTime().ToString('o')
        BIOSVendor = $bios.Manufacturer; BIOSVersion = $bios.SMBIOSBIOSVersion; BIOSSerial = $bios.SerialNumber
        SecureBoot = [string]$sb; TPMPresent = [bool]$tpm; TPMEnabled = $(if ($tpm) { $tpm.IsEnabled_InitialValue } else { $null }); TPMSpec = $(if ($tpm) { $tpm.SpecVersion } else { $null })
        CollectorIsAdmin = $Global:WF.IsAdmin
    }
    if ($sb -eq $false) { Add-Finding Medium 'SystemInfo' 'Secure Boot' 'Secure Boot is disabled' }
    if (-not $tpm) { Add-Finding Low 'SystemInfo' 'TPM' 'TPM not detected (or not admin)' }
    $hf = Get-CimInstance Win32_QuickFixEngineering | Select-Object HotFixID, Description, InstalledOn, InstalledBy
    @{ Summary = $info; HotFixes = $hf }
}
# ===== module: USBHistory.ps1 =====
function Invoke-CollectorUSBHistory {
    $usbstor = foreach ($dev in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR' -ErrorAction SilentlyContinue) {
        foreach ($inst in Get-ChildItem $dev.PSPath -ErrorAction SilentlyContinue) {
            $p = Get-ItemProperty $inst.PSPath -ErrorAction SilentlyContinue
            $first = $null; $last = $null
            try { $first = (Get-ItemProperty "$($inst.PSPath)\Properties\{83da6326-97a6-4088-9453-a1923f573b29}\0064" -ErrorAction Stop).'(default)' } catch {}
            try { $last = (Get-ItemProperty "$($inst.PSPath)\Properties\{83da6326-97a6-4088-9453-a1923f573b29}\0066" -ErrorAction Stop).'(default)' } catch {}
            [pscustomobject]@{ Device = $dev.PSChildName; Serial = $inst.PSChildName; FriendlyName = $p.FriendlyName; FirstInstall = [string]$first; LastArrival = [string]$last }
        }
    }
    $usb = foreach ($dev in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Enum\USB' -ErrorAction SilentlyContinue) {
        foreach ($inst in Get-ChildItem $dev.PSPath -ErrorAction SilentlyContinue) { $p = Get-ItemProperty $inst.PSPath -ErrorAction SilentlyContinue
            [pscustomobject]@{ VidPid = $dev.PSChildName; Instance = $inst.PSChildName; Description = $p.DeviceDesc; Service = $p.Service; Mfg = $p.Mfg } }
    }
    $mounted = Get-RegValues 'HKLM:\SYSTEM\MountedDevices' | Select-Object Name
    $pnp = @(); try { $pnp = Get-PnpDevice -Class DiskDrive, USB -ErrorAction Stop | Select-Object Class, FriendlyName, InstanceId, Status, Present } catch {}
    @{ USBSTOR = $usbstor; USBDevices = $usb; MountedDevices = $mounted; PnPCurrent = $pnp }
}
# ===== module: Users.ps1 =====
function Invoke-CollectorUsers {
    $users = Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True' | Select-Object Name, SID, Disabled, Lockout, PasswordRequired, PasswordExpires, Description
    $lu = @{}; try { Get-LocalUser | ForEach-Object { $lu[$_.Name] = $_ } } catch {}
    $users = $users | ForEach-Object { $l = $lu[$_.Name]; $_ | Add-Member -NotePropertyName LastLogon -NotePropertyValue $(if ($l) { $l.LastLogon }) -PassThru | Add-Member -NotePropertyName PasswordLastSet -NotePropertyValue $(if ($l) { $l.PasswordLastSet }) -PassThru }
    $groups = @()
    foreach ($g in Get-CimInstance Win32_Group -Filter 'LocalAccount=True') {
        $members = @(Get-CimAssociatedInstance -InputObject $g -ResultClassName Win32_Account -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Domain)\$($_.Name)" })
        $groups += [pscustomobject]@{ Group = $g.Name; SID = $g.SID; Members = ($members -join '; ') }
        if ($g.SID -eq 'S-1-5-32-544') { foreach ($mm in $members) { if ($mm -notmatch '\\(Administrator|Domain Admins)$') { Add-Finding Low 'Users' $mm 'Member of local Administrators' } } }
    }
    $guest = $users | Where-Object { $_.SID -like '*-501' -and -not $_.Disabled }
    if ($guest) { Add-Finding Medium 'Users' 'Guest' 'Guest account is enabled' }
    $sessions = Get-CimInstance Win32_LogonSession | ForEach-Object {
        $s = $_; $acc = Get-CimAssociatedInstance -InputObject $s -ResultClassName Win32_Account -ErrorAction SilentlyContinue | Select-Object -First 1
        [pscustomobject]@{ LogonId = $s.LogonId; LogonType = $s.LogonType; StartTime = $s.StartTime; AuthPackage = $s.AuthenticationPackage; Account = $(if ($acc) { "$($acc.Domain)\$($acc.Name)" }) }
    }
    $quser = @(); try { $quser = (quser.exe 2>$null) | ForEach-Object { [pscustomobject]@{ Line = $_ } } } catch {}
    $profiles = Get-CimInstance Win32_UserProfile | Select-Object LocalPath, SID, LastUseTime, Special, Loaded
    @{ LocalUsers = $users; LocalGroups = $groups; LogonSessions = $sessions; InteractiveSessions = $quser; Profiles = $profiles }
}
# ===== module: WMIPersistence.ps1 =====
function Invoke-CollectorWMIPersistence {
    $ns = 'root\subscription'
    $filters = Get-CimInstance -Namespace $ns -ClassName __EventFilter -ErrorAction Stop | Select-Object Name, Query, QueryLanguage, EventNamespace
    $consumers = Get-CimInstance -Namespace $ns -ClassName __EventConsumer -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Class = $_.CimClass.CimClassName; Name = $_.Name; CommandLine = $_.CommandLineTemplate; Executable = $_.ExecutablePath; Script = $_.ScriptText } }
    $bind = Get-CimInstance -Namespace $ns -ClassName __FilterToConsumerBinding -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Filter = [string]$_.Filter; Consumer = [string]$_.Consumer } }
    foreach ($c in $consumers) { if ($c.Name -notin 'SCM Event Log Consumer','BVTConsumer') { Add-Finding High 'WMI' "$($c.Class): $($c.Name)" "WMI event consumer: $($c.CommandLine)$($c.Script)" } }
    @{ Filters = $filters; Consumers = $consumers; Bindings = $bind }
}
#endregion WF-MODULES

$ScriptRoot = $null
if ($PSScriptRoot) { $ScriptRoot = $PSScriptRoot } elseif ($MyInvocation.MyCommand.Path) { $ScriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path }

# powershell -File / RTR -CommandLine pass "a,b" as one string -> split
if ($Modules) { $Modules = @($Modules | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
if ($ProcessDumps) { $ProcessDumps = @($ProcessDumps | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }

# ---- Mode detection -------------------------------------------------------
$IsSystem = $false
try { $IsSystem = ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -eq 'S-1-5-18') } catch {}
$IsRTR = [bool]$RTR
if (-not $IsRTR -and $IsSystem -and -not [Environment]::UserInteractive) { $IsRTR = $true }
if ($IsRTR) { $ProgressPreference = 'SilentlyContinue'; $ConfirmPreference = 'None' }
function Write-Status([string]$Message, [string]$Color = 'Gray') {
    # In RTR write straight to stdout (never into the pipeline, so collector return values stay clean)
    if ($IsRTR) { [Console]::Out.WriteLine($Message) } else { Write-Host $Message -ForegroundColor $Color }
}

if (-not $OutputPath) {
    if ($IsRTR -or -not $ScriptRoot) { $OutputPath = Join-Path $env:SystemRoot 'Temp\WinForensics' } else { $OutputPath = Join-Path $ScriptRoot 'Output' }
}
if (-not $ToolsPath) {
    if ($IsRTR -or -not $ScriptRoot) { $ToolsPath = Join-Path $OutputPath 'tools' } else { $ToolsPath = Join-Path $ScriptRoot 'tools' }
}
$HiveWorkDir = Join-Path $env:SystemRoot 'Temp\WF_hivework'

# ---- Cleanup --------------------------------------------------------------
if ($Cleanup) {
    foreach ($k in @(Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -like 'WF_*' })) {
        [gc]::Collect(); & reg.exe unload "HKU\$($k.PSChildName)" 2>&1 | Out-Null
        Write-Status "Unloaded leftover hive HKU\$($k.PSChildName): exit $LASTEXITCODE"
    }
    if (Test-Path -LiteralPath $HiveWorkDir) { Remove-Item -LiteralPath $HiveWorkDir -Recurse -Force -ErrorAction SilentlyContinue }
    $full = [IO.Path]::GetFullPath($OutputPath).TrimEnd('\')
    if ($full -notmatch '(?i)[\\/]WinForensics$') { Write-Status "Cleanup refused: '$full' must end with \WinForensics (only the tool's own work folder is deleted)."; return }
    if (Test-Path -LiteralPath $full) { Remove-Item -LiteralPath $full -Recurse -Force -ErrorAction SilentlyContinue }
    Write-Status ("Cleanup: {0} removed={1}" -f $full, (-not (Test-Path -LiteralPath $full)))
    return
}

$isWin = ($env:OS -eq 'Windows_NT')
if (-not $isWin) { Write-Warning 'This tool is intended for Windows. Most collectors will fail on this OS.' }
$IsAdmin = $false
try { $IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch {}
if (-not $IsAdmin) { Write-Warning 'Not running as Administrator: Security log, BitLocker, some registry/process data will be missing. Continuing with reduced scope.' }

# ---- Case folder (new / resume) -------------------------------------------
$OutDir = $null
if ($ResumeFolder) { $OutDir = $ResumeFolder }
elseif ($Resume -or $Stage -in 'Stage2', 'Stage3') {
    $prev = Get-ChildItem -Path $OutputPath -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -like "$($env:COMPUTERNAME)_*" -and (Test-Path (Join-Path $_.FullName 'state')) } | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($prev -and ($Resume -or $prev.LastWriteTime -gt (Get-Date).AddHours(-12))) { $OutDir = $prev.FullName }
    elseif ($Resume) { Write-Warning "No previous case folder under $OutputPath - starting a new one." }
}
$Resuming = [bool]$OutDir -and (Test-Path (Join-Path $OutDir 'state'))
if (-not $OutDir) { $OutDir = Join-Path $OutputPath ("{0}_{1}" -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd_HHmmss')) }
$DataDir = Join-Path $OutDir 'data'; $StateDir = Join-Path $OutDir 'state'
New-Item -ItemType Directory -Path $DataDir, $StateDir -Force | Out-Null
$LogFile = Join-Path $OutDir 'collection.log'
$StatusFile = Join-Path $OutDir 'status.txt'
function Write-Log([string]$m) { $l = "[{0}] {1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $m; Add-Content -Path $LogFile -Value $l; Write-Verbose $l }

# ---- Detach: relaunch in a background process and return immediately ------
if ($Detach) {
    $self = $null
    if ($WF_Inlined) {
        $self = Join-Path $OutputPath 'WinForensics-RTR-run.ps1'
        if ($PSCommandPath -and (Test-Path -LiteralPath $PSCommandPath)) { Copy-Item -LiteralPath $PSCommandPath -Destination $self -Force }
        elseif ($MyInvocation.MyCommand.ScriptBlock) { Set-Content -Path $self -Value $MyInvocation.MyCommand.ScriptBlock.ToString() -Encoding UTF8 }
        else { $self = $null }
    } elseif ($PSCommandPath) { $self = $PSCommandPath }
    if (-not $self) { Write-Status 'Detach failed: cannot locate own script text. Run without -Detach (use -Stage).'; return }
    $argList = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', "`"$self`"")
    foreach ($kv in $PSBoundParameters.GetEnumerator()) {
        if ($kv.Key -in 'Detach', 'Resume', 'ResumeFolder', 'RTR') { continue }
        if ($kv.Value -is [System.Management.Automation.SwitchParameter]) { if ($kv.Value.IsPresent) { $argList += "-$($kv.Key)" } }
        elseif ($kv.Value -is [array]) { $argList += "-$($kv.Key)"; $argList += (@($kv.Value) -join ',') }
        else { $argList += "-$($kv.Key)"; $argList += "`"$($kv.Value)`"" }
    }
    $argList += '-ResumeFolder', "`"$OutDir`""
    if ($IsRTR) { $argList += '-RTR' }
    Set-Content -Path $StatusFile -Value "QUEUED $(Get-Date -Format o)"
    $p = Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe') -ArgumentList $argList -WindowStyle Hidden -PassThru
    Write-Log "Detached child PID $($p.Id): $($argList -join ' ')"
    Write-Status "WinForensics $WFVersion detached (PID $($p.Id)) Stage=$Stage"
    Write-Status "Case folder: $OutDir"
    Write-Status "Poll: cat `"$StatusFile`"   (DONE line contains zip path)"
    return
}

Set-Content -Path $StatusFile -Value "RUNNING Stage=$Stage PID=$PID started $(Get-Date -Format o)"
Write-Log "WinForensics $WFVersion start: Stage=$Stage RTR=$IsRTR Admin=$IsAdmin System=$IsSystem Resume=$Resuming Inlined=$WF_Inlined PS=$($PSVersionTable.PSVersion)"

# Shared context + findings
$Global:WF = [ordered]@{ IsAdmin = $IsAdmin; Quick = [bool]$Quick; SkipEventLogs = [bool]$SkipEventLogs; IsRTR = $IsRTR; Findings = New-Object System.Collections.ArrayList; UserHives = @(); OutDir = $OutDir; ToolsPath = $ToolsPath; BrowserDays = $(if ($BrowserDays -gt 0) { $BrowserDays } else { 30 }); SkipBrowserHistory = [bool]$SkipBrowserHistory; BrowserRawCopy = [bool]$BrowserRawCopy }
function Add-Finding {
    param([ValidateSet('High', 'Medium', 'Low')][string]$Severity, [string]$Category, [string]$Item, [string]$Reason)
    [void]$Global:WF.Findings.Add([pscustomobject]@{ Severity = $Severity; Category = $Category; Item = $Item; Reason = $Reason })
}

# ---- Module selection ------------------------------------------------------
$StageMap = [ordered]@{
    Stage1 = @('SystemInfo', 'Processes', 'Network', 'Users', 'Shares', 'Defender', 'Firewall', 'BitLocker')                                  # volatile / quick
    Stage2 = @('RegistryPersistence', 'Services', 'ScheduledTasks', 'StartupFolders', 'WMIPersistence', 'Drivers', 'Applications', 'USBHistory') # persistence
    Stage3 = @('EventLogs', 'Prefetch', 'RecentFiles', 'PSHistory', 'Browsers')                                                               # logs/artifacts (+timeline)
}
$AllModules = @($StageMap.Stage1) + @($StageMap.Stage2) + @($StageMap.Stage3)
switch ($Stage) { 'All' { $order = $AllModules } 'Memory' { $order = @() } default { $order = @($StageMap[$Stage]) } }
if ($Modules) { $order = @($AllModules | Where-Object { $Modules -contains $_ }) }
if ($SkipEventLogs) { $order = @($order | Where-Object { $_ -ne 'EventLogs' }) }
if ($NoBrowserData) { $order = @($order | Where-Object { $_ -ne 'Browsers' }) }
if ($Resuming -and -not $Modules) {
    $skip = @($order | Where-Object { Test-Path (Join-Path $StateDir "$_.xml") })
    if ($skip) { Write-Log "Resume: skipping already collected: $($skip -join ',')"; $order = @($order | Where-Object { $skip -notcontains $_ }) }
}
$doMemory = ($CaptureMemory -or $ProcessDumps -or $Stage -eq 'Memory') -and ($Stage -in 'All', 'Memory', 'Stage1')
$doTimeline = $Timeline -or $Stage -eq 'Stage3'

function Invoke-WFStep {
    param([string]$Name, [scriptblock]$Action)
    $sw = [Diagnostics.Stopwatch]::StartNew(); $status = 'OK'; $err = ''; $datasets = @{}; $f0 = $Global:WF.Findings.Count
    try {
        $datasets = & $Action
        if (-not $datasets) { $datasets = @{} }
        foreach ($k in @($datasets.Keys)) { Export-Dataset -Name "${Name}_$k" -Data $datasets[$k] -Dir $DataDir }
    } catch { $status = 'Error'; $err = $_.Exception.Message; Write-Log "ERROR $Name : $err" }
    $sw.Stop()
    if ($datasets.Acquisition -and $datasets.Acquisition.Status -ne 'OK' -and $status -eq 'OK') { $status = 'Skipped'; $err = $datasets.Acquisition.Status }
    $counts = @{}; foreach ($k in @($datasets.Keys)) { $counts[$k] = @($datasets[$k]).Count }
    $newF = @(); $n = $Global:WF.Findings.Count; if ($n -gt $f0) { $newF = @($Global:WF.Findings[$f0..($n - 1)]) }
    $r = [pscustomobject]@{ Module = $Name; Status = $status; Seconds = [math]::Round($sw.Elapsed.TotalSeconds, 2); Error = $err; Counts = $counts; Data = $datasets; Findings = $newF; CollectedAt = (Get-Date).ToString('o') }
    try { Export-Clixml -InputObject $r -Path (Join-Path $StateDir "$Name.xml") -Depth 5 } catch { Write-Log "WARN state save failed for $Name : $($_.Exception.Message)" }
    Write-Log ("{0} {1} in {2:n1}s" -f $Name, $status, $sw.Elapsed.TotalSeconds)
    $r
}

# ---- Collection --------------------------------------------------------------
$runResults = @()
# Order of volatility: memory first
if ($doMemory) {
    Write-Progress -Activity 'WinForensics live triage' -Status 'Memory capture (runs first)' -PercentComplete 0
    $runResults += Invoke-WFStep -Name 'MemoryCapture' -Action { Invoke-CollectorMemoryCapture -OutDir $OutDir -ToolsDir $ToolsPath -ProcessDumps $ProcessDumps }
}
try {
    if ($LoadUserHives -and $order.Count) {
        if ($IsAdmin) { Mount-OfflineUserHives -WorkDir $HiveWorkDir } else { Write-Warning '-LoadUserHives requires Administrator/SYSTEM - skipped.' }
    }
    $i = 0
    foreach ($m in $order) {
        $i++
        Write-Progress -Activity 'WinForensics live triage' -Status "[$i/$($order.Count)] $m" -PercentComplete ([int](($i - 1) / [Math]::Max(1, $order.Count) * 100))
        if (-not (Get-Command "Invoke-Collector$m" -ErrorAction SilentlyContinue)) { Write-Log "ERROR $m : collector not loaded"; continue }
        $fn = "Invoke-Collector$m"
        $runResults += Invoke-WFStep -Name $m -Action { & $fn }
    }
} finally {
    if (@($Global:WF.UserHives).Count) { Dismount-OfflineUserHives }
}
Write-Progress -Activity 'WinForensics live triage' -Status 'Building report' -PercentComplete 95

# ---- Merge with earlier stages (state\*.xml) -------------------------------
$byName = @{}
foreach ($f in @(Get-ChildItem -Path $StateDir -Filter '*.xml' -ErrorAction SilentlyContinue)) {
    if ($runResults | Where-Object { $_.Module -eq $f.BaseName }) { continue }
    try { $byName[$f.BaseName] = Import-Clixml -Path $f.FullName } catch { Write-Log "WARN cannot load state $($f.Name)" }
}
foreach ($r in $runResults) { $byName[$r.Module] = $r }
$results = @(foreach ($n in @('MemoryCapture') + $AllModules) { if ($byName.ContainsKey($n)) { $byName[$n] } })
$allFindings = @($results | ForEach-Object { @($_.Findings) } | Where-Object { $_ })

$allFindings | Export-Csv -Path (Join-Path $DataDir 'SuspiciousFindings.csv') -NoTypeInformation -Encoding UTF8
$results | Select-Object Module, Status, Seconds, Error, CollectedAt | Export-Csv (Join-Path $OutDir 'collector_status.csv') -NoTypeInformation -Encoding UTF8
$TimelineData = $null
if ($doTimeline) {
    Write-Progress -Activity 'WinForensics live triage' -Status 'Building timeline' -PercentComplete 96
    try { $TimelineData = New-TimelineEvents -Results $results
        $TimelineData | Export-Csv -Path (Join-Path $OutDir 'timeline.csv') -NoTypeInformation -Encoding UTF8
        Write-Log "Timeline: $(@($TimelineData).Count) events"
    } catch { Write-Log "ERROR Timeline : $($_.Exception.Message)" }
}
New-ForensicsReport -Results $results -Findings $allFindings -Path (Join-Path $OutDir 'report.html') -IsAdmin $IsAdmin -Timeline $TimelineData

# ---- SHA256 manifest (excludes internal state) -----------------------------
$manifest = Join-Path $OutDir 'manifest_sha256.txt'
Get-ChildItem -Path $OutDir -Recurse -File | Where-Object { $_.FullName -ne $manifest -and $_.FullName -notlike "$StateDir\*" -and $_.Name -ne 'status.txt' } | ForEach-Object {
    "{0}  {1}" -f (Get-FileHash -Algorithm SHA256 -Path $_.FullName).Hash, $_.FullName.Substring($OutDir.Length + 1)
} | Set-Content -Path $manifest -Encoding UTF8

# ---- Zip (RTR default) -------------------------------------------------------
$zipPath = $null
if (($IsRTR -or $Zip) -and -not $NoZip) {
    Write-Progress -Activity 'WinForensics live triage' -Status 'Compressing' -PercentComplete 98
    $zipPath = "$OutDir.zip"
    if (Test-Path -LiteralPath $zipPath) { Remove-Item -LiteralPath $zipPath -Force }
    $items = @(Get-ChildItem -Path $OutDir | Where-Object { $_.Name -notin 'memory', 'state', 'status.txt' } | ForEach-Object { $_.FullName })
    try { Compress-Archive -Path $items -DestinationPath $zipPath -CompressionLevel Optimal -ErrorAction Stop }
    catch { Write-Log "ERROR zip: $($_.Exception.Message)"; $zipPath = $null }
}
Write-Progress -Activity 'WinForensics live triage' -Completed

# ---- Compact summary ---------------------------------------------------------
$hi = @($allFindings | Where-Object Severity -eq 'High'); $me = @($allFindings | Where-Object Severity -eq 'Medium').Count; $lo = @($allFindings | Where-Object Severity -eq 'Low').Count
$sum = New-Object System.Collections.ArrayList
[void]$sum.Add("WinForensics $WFVersion | $env:COMPUTERNAME | Stage=$Stage | Admin=$IsAdmin | RTR=$IsRTR | PS $($PSVersionTable.PSVersion)")
[void]$sum.Add('Ran: ' + $(if ($runResults) { ($runResults | ForEach-Object { "$($_.Module)=$($_.Status)($([int]$_.Seconds)s)" }) -join ' ' } else { '(nothing new)' }))
$errs = @($results | Where-Object { $_.Status -eq 'Error' })
[void]$sum.Add("Collected total: $($results.Count) modules; errors: $(if ($errs) { ($errs | ForEach-Object Module) -join ',' } else { 'none' })")
$left = @($AllModules | Where-Object { -not $byName.ContainsKey($_) })
if ($left -and $Stage -ne 'All') { [void]$sum.Add("Not yet collected: $($left -join ',')") }
[void]$sum.Add("Findings: High=$($hi.Count) Medium=$me Low=$lo")
foreach ($h in ($hi | Select-Object -First 5)) { $t = "  [H] $($h.Category) | $($h.Item) | $($h.Reason)"; if ($t.Length -gt 160) { $t = $t.Substring(0, 160) + '...' }; [void]$sum.Add($t) }
$mem = $byName['MemoryCapture']
if ($mem -and $mem.Data.Acquisition) {
    $a = $mem.Data.Acquisition
    [void]$sum.Add("Memory: $($a.Status) $($a.Image) $($a.ImageSizeMB) MB SHA256=$($a.ImageSHA256)")
    if ($a.ImageSizeMB -gt 4000) { [void]$sum.Add('  WARNING: image > ~4 GB - RTR get is reported to be limited to 4 GB; use a network share or split the file.') }
}
[void]$sum.Add("Output: $OutDir")
if ($zipPath -and (Test-Path -LiteralPath $zipPath)) {
    $zi = Get-Item -LiteralPath $zipPath
    [void]$sum.Add("Zip: $zipPath ($([math]::Round($zi.Length / 1MB, 1)) MB) SHA256=$((Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash)")
    [void]$sum.Add("Next: get `"$zipPath`"")
}
$sum | Set-Content -Path (Join-Path $OutDir 'summary.txt') -Encoding UTF8
Set-Content -Path $StatusFile -Value ("DONE {0} zip={1}" -f (Get-Date -Format o), $zipPath)
Write-Log 'Finished.'
if ($IsRTR) { foreach ($l in $sum) { Write-Status $l } }
else { Write-Host ''; foreach ($l in $sum) { Write-Host $l -ForegroundColor $(if ($l -like 'Findings*' -and $hi.Count) { 'Red' } elseif ($l -like 'Output*') { 'Green' } else { 'Gray' }) } }
