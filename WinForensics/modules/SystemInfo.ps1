function Invoke-CollectorSystemInfo {
    $os = Get-CimInstance Win32_OperatingSystem; $cs = Get-CimInstance Win32_ComputerSystem; $bios = Get-CimInstance Win32_BIOS
    $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
    $sb = $null; try { $sb = Confirm-SecureBootUEFI -ErrorAction Stop } catch { $sb = 'Unknown/NotAdmin/Legacy' }
    $tpm = $null; try { $tpm = Get-CimInstance -Namespace root\cimv2\Security\MicrosoftTpm -ClassName Win32_Tpm -ErrorAction Stop } catch {}
    $info = [pscustomobject]@{
        ComputerName = $env:COMPUTERNAME; Domain = $cs.Domain; Manufacturer = $cs.Manufacturer; Model = $cs.Model
        OS = $os.Caption; Version = $os.Version; DisplayVersion = $cv.DisplayVersion; Build = "$($cv.CurrentBuild).$($cv.UBR)"
        InstallDate = $os.InstallDate; LastBoot = $os.LastBootUpTime; UptimeHours = [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalHours, 1)
        TimeZone = (Get-TimeZone).Id; CollectedAtUTC = (Get-Date).ToUniversalTime().ToString('o')
        BIOSVendor = $bios.Manufacturer; BIOSVersion = $bios.SMBIOSBIOSVersion; BIOSSerial = $bios.SerialNumber
        SecureBoot = [string]$sb; TPMPresent = [bool]$tpm; TPMEnabled = $(if ($tpm) { $tpm.IsEnabled_InitialValue } else { $null }); TPMSpec = $(if ($tpm) { $tpm.SpecVersion } else { $null })
        CollectorIsAdmin = $Global:WF.IsAdmin
    }
    if ($sb -eq $false) { Add-Finding Medium 'SystemInfo' 'Secure Boot' 'Secure Boot is disabled' }
    if (-not $tpm) { Add-Finding Low 'SystemInfo' 'TPM' 'TPM not detected (or not admin)' }
    $hf = Get-CimInstance Win32_QuickFixEngineering | Select-Object HotFixID, Description, InstalledOn, InstalledBy
    @{ Summary = $info; HotFixes = $hf }
}
