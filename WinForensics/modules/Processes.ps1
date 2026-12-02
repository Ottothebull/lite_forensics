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
