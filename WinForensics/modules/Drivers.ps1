function Invoke-CollectorDrivers {
    $signed = @{}; try { Get-CimInstance Win32_PnPSignedDriver | ForEach-Object { if ($_.DeviceName) { $signed[$_.DeviceName] = $_ } } } catch {}
    $drivers = foreach ($d in Get-CimInstance Win32_SystemDriver) {
        $path = Resolve-BinaryPath $d.PathName
        $sig = if ($Global:WF.Quick) { [pscustomobject]@{ SigStatus = 'Skipped(Quick)'; Signer = ''; SHA256 = '' } } else { Get-SigInfo $path }
        $o = [pscustomobject]@{ Name = $d.Name; DisplayName = $d.DisplayName; State = $d.State; StartMode = $d.StartMode; Path = $path; SigStatus = $sig.SigStatus; Signer = $sig.Signer; SHA256 = $sig.SHA256 }
        if ($d.State -eq 'Running' -and $sig.SigStatus -and $sig.SigStatus -notin 'Valid','Skipped(Quick)') { Add-Finding High 'Drivers' $d.Name "Running driver not validly signed ($($sig.SigStatus)): $path" }
        if (Test-SuspiciousPath $path) { Add-Finding High 'Drivers' $d.Name "Driver in unusual path: $path" }
        $o
    }
    $pnp = $signed.Values | Select-Object DeviceName, DriverVersion, DriverProviderName, Signer, IsSigned, InfName, DriverDate
    foreach ($p in $pnp | Where-Object { $_.IsSigned -eq $false }) { Add-Finding Medium 'Drivers' $p.DeviceName 'PnP driver reported unsigned' }
    @{ SystemDrivers = $drivers; PnPSignedDrivers = $pnp }
}
