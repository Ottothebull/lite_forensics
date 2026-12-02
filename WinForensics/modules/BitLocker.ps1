function Invoke-CollectorBitLocker {
    $vol = @()
    try { $vol = Get-BitLockerVolume -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ Mount = $_.MountPoint; VolumeType = [string]$_.VolumeType; Protection = [string]$_.ProtectionStatus; Status = [string]$_.VolumeStatus; Method = [string]$_.EncryptionMethod; Percent = $_.EncryptionPercentage; Protectors = (($_.KeyProtector | ForEach-Object { [string]$_.KeyProtectorType }) -join ',') } } }
    catch { $vol = Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ Mount = $_.DriveLetter; Protection = $_.ProtectionStatus; Status = $_.ConversionStatus } } }
    foreach ($v in $vol | Where-Object { $_.VolumeType -eq 'OperatingSystem' -and $_.Protection -ne 'On' }) { Add-Finding Medium 'BitLocker' $v.Mount 'OS volume not BitLocker-protected' }
    @{ Volumes = $vol }
}
