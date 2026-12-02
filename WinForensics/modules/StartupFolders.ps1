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
