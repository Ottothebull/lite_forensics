function Invoke-CollectorPSHistory {
    $out = foreach ($u in Get-ChildItem "$env:SystemDrive\Users" -Directory -ErrorAction SilentlyContinue) {
        $f = Join-Path $u.FullName 'AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt'
        if (Test-Path -LiteralPath $f) { $n = 0; Get-Content -LiteralPath $f -ErrorAction SilentlyContinue | ForEach-Object { $n++
            if ((Test-LOLBinCmd $_) -or $_ -match '(?i)downloadstring|invoke-webrequest.*\|\s*iex|set-mppreference|add-mppreference|bypass|mimikatz|vssadmin|wevtutil\s+cl|Clear-EventLog') { Add-Finding Medium 'PSHistory' "$($u.Name):$n" $_ }
            [pscustomobject]@{ User = $u.Name; Line = $n; Command = $_ } } }
    }
    @{ History = $out }
}
