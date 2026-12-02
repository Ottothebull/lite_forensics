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
