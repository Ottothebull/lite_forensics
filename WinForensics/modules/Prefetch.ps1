function Invoke-CollectorPrefetch {
    $pf = Get-ChildItem "$env:SystemRoot\Prefetch" -Filter *.pf -ErrorAction Stop | Sort-Object LastWriteTime -Descending | Select-Object @{n = 'Executable'; e = { ($_.Name -replace '-[0-9A-F]{8}\.pf$', '') } }, Name, CreationTime, LastWriteTime, Length
    foreach ($p in $pf) { if ($p.Executable -match '^(?i)(MIMIKATZ|PSEXEC|PSEXESVC|PROCDUMP|NC|NC64|RCLONE|ADFIND|LAZAGNE|SHARPHOUND|WCE)\.EXE$') { Add-Finding High 'Prefetch' $p.Executable "Known offensive/dual-use tool executed (last $($p.LastWriteTime))" } }
    @{ Prefetch = $pf }
}
