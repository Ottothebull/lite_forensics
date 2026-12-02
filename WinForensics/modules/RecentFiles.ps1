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
