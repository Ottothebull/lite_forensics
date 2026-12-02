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
