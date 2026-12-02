# Shared helpers (read-only)
function Export-Dataset {
    param([string]$Name, $Data, [string]$Dir)
    $arr = @($Data | Where-Object { $_ -ne $null })
    $safe = $Name -replace '[^\w\-]', '_'
    if ($arr.Count -gt 0) {
        $arr | Export-Csv -Path (Join-Path $Dir "$safe.csv") -NoTypeInformation -Encoding UTF8
        ConvertTo-Json -InputObject $arr -Depth 4 | Set-Content -Path (Join-Path $Dir "$safe.json") -Encoding UTF8
    }
}
function Get-SigInfo {
    param([string]$Path)
    $r = [ordered]@{ SigStatus = ''; Signer = ''; SHA256 = '' }
    if ($Path -and (Test-Path -LiteralPath $Path -PathType Leaf -ErrorAction SilentlyContinue)) {
        try { $s = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop; $r.SigStatus = [string]$s.Status; if ($s.SignerCertificate) { $r.Signer = $s.SignerCertificate.Subject } } catch {}
        try { $r.SHA256 = (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash } catch {}
    }
    [pscustomobject]$r
}
# Extract an executable path from a command line / ImagePath
function Resolve-BinaryPath {
    param([string]$Cmd)
    if (-not $Cmd) { return $null }
    $c = [Environment]::ExpandEnvironmentVariables($Cmd.Trim())
    $c = $c -replace '^\\\?\?\\', '' -replace '^\\SystemRoot\\', "$env:SystemRoot\" -replace '^(?i)system32\\', "$env:SystemRoot\System32\"
    if ($c -match '^"([^"]+)"') { return $Matches[1] }
    if ($c -match '^(.+?\.(exe|dll|sys|com|bat|cmd|ps1|scr))(\s|,|$)') { return $Matches[1] }
    return ($c -split '\s')[0]
}
function Test-SuspiciousPath {
    param([string]$Path)
    if (-not $Path) { return $false }
    return ($Path -match '(?i)\\(Temp|AppData\\Local\\Temp|Downloads|Public|ProgramData\\[^\\]+\.exe|Users\\[^\\]+\\AppData\\Roaming)\\' -or $Path -match '(?i)\\Windows\\Tasks\\|\\Perflogs\\|\$Recycle')
}
function Test-LOLBinCmd {
    param([string]$Cmd)
    return ($Cmd -match '(?i)(powershell|pwsh).*(-enc|-e\s|-w\s+hidden|iex|downloadstring|frombase64)|mshta|rundll32.*(javascript|http)|regsvr32.*(/i:http|scrobj)|certutil.*(-urlcache|-decode)|bitsadmin|wscript|cscript.*\.(js|vbs)')
}
function Get-RegValues {
    param([string]$Key)
    $out = @()
    if (Test-Path -LiteralPath $Key) {
        $p = Get-ItemProperty -LiteralPath $Key -ErrorAction SilentlyContinue
        if ($p) { foreach ($n in $p.PSObject.Properties) { if ($n.Name -notmatch '^PS(Path|ParentPath|ChildName|Drive|Provider)$') { $out += [pscustomobject]@{ Key = $Key; Name = $n.Name; Value = [string]$n.Value } } } }
    }
    $out
}

# ---- User registry hives (SYSTEM/RTR context: HKCU is SYSTEM's own hive) ----
function Get-ProfileMap {
    $m = @{}
    foreach ($k in @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -ErrorAction SilentlyContinue)) {
        $p = (Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue).ProfileImagePath
        if ($p) { $m[$k.PSChildName] = [Environment]::ExpandEnvironmentVariables($p) }
    }
    $m
}
function Get-UserHiveRoots {
    $map = Get-ProfileMap; $out = @()
    foreach ($h in @(Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue)) {
        $n = $h.PSChildName
        if ($n -match '^S-1-5-21-[\d-]+$') { $out += [pscustomobject]@{ SID = $n; User = $(if ($map[$n]) { Split-Path $map[$n] -Leaf } else { $n }); Root = "Registry::HKEY_USERS\$n"; Source = 'LoggedOn' } }
    }
    foreach ($x in @($Global:WF.UserHives)) { if ($x) { $out += $x } }
    if (-not $out) { $out += [pscustomobject]@{ SID = ''; User = $env:USERNAME; Root = 'HKCU:'; Source = 'HKCU' } }
    $out
}
# Loads a COPY of NTUSER.DAT of logged-off users (original file never opened for write) under HKU\WF_<sid>.
function Mount-OfflineUserHives {
    param([string]$WorkDir)
    $loaded = @(Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | ForEach-Object { $_.PSChildName })
    $map = Get-ProfileMap
    New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null
    foreach ($sid in @($map.Keys)) {
        if ($sid -notmatch '^S-1-5-21-[\d-]+$' -or $loaded -contains $sid) { continue }
        $src = Join-Path $map[$sid] 'NTUSER.DAT'
        if (-not (Test-Path -LiteralPath $src)) { continue }
        $key = 'WF_' + ($sid -replace '-', '_'); $copy = Join-Path $WorkDir "$key.dat"
        try {
            Copy-Item -LiteralPath $src -Destination $copy -Force -ErrorAction Stop
            foreach ($l in 'LOG1', 'LOG2') { if (Test-Path -LiteralPath "$src.$l") { Copy-Item -LiteralPath "$src.$l" -Destination "$copy.$l" -Force -ErrorAction SilentlyContinue } }
            $o = & reg.exe load "HKU\$key" "$copy" 2>&1
            if ($LASTEXITCODE -eq 0) {
                $Global:WF.UserHives += [pscustomobject]@{ SID = $sid; User = (Split-Path $map[$sid] -Leaf); Root = "Registry::HKEY_USERS\$key"; Source = 'OfflineCopy'; Key = $key; Copy = $copy }
                Write-Log "Loaded copy of $src as HKU\$key"
            } else { Write-Log "reg load failed for $sid : $o" }
        } catch { Write-Log "Hive copy failed for $sid : $($_.Exception.Message)" }
    }
}
function Dismount-OfflineUserHives {
    foreach ($h in @($Global:WF.UserHives)) {
        if (-not $h.Key) { continue }
        $ok = $false
        for ($t = 0; $t -lt 5 -and -not $ok; $t++) {
            [gc]::Collect(); [gc]::WaitForPendingFinalizers()
            & reg.exe unload "HKU\$($h.Key)" 2>&1 | Out-Null
            if ($LASTEXITCODE -eq 0) { $ok = $true } else { Start-Sleep -Seconds 1 }
        }
        if ($ok) { Get-ChildItem -Path "$($h.Copy)*" -Force -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue; Write-Log "Unloaded HKU\$($h.Key)" }
        else { Write-Log "WARNING could not unload HKU\$($h.Key) - run with -Cleanup" }
    }
    $Global:WF.UserHives = @()
}
function Write-Status([string]$Message, [string]$Color = 'Gray') {
    if ($Global:WF -and $Global:WF.IsRTR) { [Console]::Out.WriteLine($Message) } else { Write-Host $Message -ForegroundColor $Color }
}
