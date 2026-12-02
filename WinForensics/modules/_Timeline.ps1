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
