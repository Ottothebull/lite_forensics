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
