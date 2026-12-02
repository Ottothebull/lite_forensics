function Invoke-CollectorUSBHistory {
    $usbstor = foreach ($dev in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR' -ErrorAction SilentlyContinue) {
        foreach ($inst in Get-ChildItem $dev.PSPath -ErrorAction SilentlyContinue) {
            $p = Get-ItemProperty $inst.PSPath -ErrorAction SilentlyContinue
            $first = $null; $last = $null
            try { $first = (Get-ItemProperty "$($inst.PSPath)\Properties\{83da6326-97a6-4088-9453-a1923f573b29}\0064" -ErrorAction Stop).'(default)' } catch {}
            try { $last = (Get-ItemProperty "$($inst.PSPath)\Properties\{83da6326-97a6-4088-9453-a1923f573b29}\0066" -ErrorAction Stop).'(default)' } catch {}
            [pscustomobject]@{ Device = $dev.PSChildName; Serial = $inst.PSChildName; FriendlyName = $p.FriendlyName; FirstInstall = [string]$first; LastArrival = [string]$last }
        }
    }
    $usb = foreach ($dev in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Enum\USB' -ErrorAction SilentlyContinue) {
        foreach ($inst in Get-ChildItem $dev.PSPath -ErrorAction SilentlyContinue) { $p = Get-ItemProperty $inst.PSPath -ErrorAction SilentlyContinue
            [pscustomobject]@{ VidPid = $dev.PSChildName; Instance = $inst.PSChildName; Description = $p.DeviceDesc; Service = $p.Service; Mfg = $p.Mfg } }
    }
    $mounted = Get-RegValues 'HKLM:\SYSTEM\MountedDevices' | Select-Object Name
    $pnp = @(); try { $pnp = Get-PnpDevice -Class DiskDrive, USB -ErrorAction Stop | Select-Object Class, FriendlyName, InstanceId, Status, Present } catch {}
    @{ USBSTOR = $usbstor; USBDevices = $usb; MountedDevices = $mounted; PnPCurrent = $pnp }
}
