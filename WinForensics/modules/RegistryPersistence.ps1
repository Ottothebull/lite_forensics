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
