function Invoke-CollectorServices {
    $out = foreach ($s in Get-CimInstance Win32_Service) {
        $path = Resolve-BinaryPath $s.PathName
        $sig = if ($Global:WF.Quick) { [pscustomobject]@{ SigStatus = ''; Signer = ''; SHA256 = '' } } else { Get-SigInfo $path }
        $isMs = $sig.Signer -match 'O=Microsoft'
        $unquoted = ($s.PathName -and $s.PathName -notmatch '^"' -and $path -match '\s' -and $path -notmatch '(?i)^C:\\Windows\\')
        if ($unquoted) { Add-Finding Medium 'Services' $s.Name "Unquoted service path with spaces: $($s.PathName)" }
        if (Test-SuspiciousPath $path) { Add-Finding High 'Services' $s.Name "Service binary in user-writable path: $path" }
        if (Test-LOLBinCmd $s.PathName) { Add-Finding High 'Services' $s.Name "Suspicious service command: $($s.PathName)" }
        if (-not $Global:WF.Quick -and $path -and -not (Test-Path -LiteralPath $path -ErrorAction SilentlyContinue)) { Add-Finding Low 'Services' $s.Name "Service binary missing: $path" }
        if (-not $Global:WF.Quick -and $sig.SigStatus -and $sig.SigStatus -ne 'Valid' -and $s.State -eq 'Running') { Add-Finding Medium 'Services' $s.Name "Running service binary not validly signed ($($sig.SigStatus))" }
        [pscustomobject]@{ Name = $s.Name; DisplayName = $s.DisplayName; State = $s.State; StartMode = $s.StartMode; StartName = $s.StartName; PathName = $s.PathName; Binary = $path; NonMicrosoft = -not $isMs; UnquotedPath = $unquoted; SigStatus = $sig.SigStatus; Signer = $sig.Signer; SHA256 = $sig.SHA256 }
    }
    @{ Services = $out; NonMicrosoft = ($out | Where-Object { $_.NonMicrosoft -and $_.Binary }) }
}
