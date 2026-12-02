function Invoke-CollectorShares {
    $sh = Get-CimInstance Win32_Share -ErrorAction Stop | Select-Object Name, Path, Description, Type
    foreach ($s in $sh | Where-Object { $_.Name -notmatch '\$$' }) { Add-Finding Low 'Shares' $s.Name "Non-admin share: $($s.Path)" }
    $mapped = Get-CimInstance Win32_MappedLogicalDisk -ErrorAction SilentlyContinue | Select-Object Name, ProviderName
    $smb = @(); try { $smb = Get-SmbSession -ErrorAction Stop | Select-Object ClientComputerName, ClientUserName, NumOpens, SecondsExists } catch {}
    $smb1 = $null; try { $smb1 = (Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol; if ($smb1) { Add-Finding Medium 'Shares' 'SMBv1' 'SMBv1 server protocol enabled' } } catch {}
    @{ Shares = $sh; MappedDrives = $mapped; SmbSessions = $smb }
}
