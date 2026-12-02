function Invoke-CollectorDefender {
    $st = Get-MpComputerStatus -ErrorAction Stop | Select-Object AMServiceEnabled, AntivirusEnabled, RealTimeProtectionEnabled, BehaviorMonitorEnabled, IoavProtectionEnabled, IsTamperProtected, AntivirusSignatureLastUpdated, AMProductVersion, QuickScanEndTime, FullScanEndTime
    if (-not $st.RealTimeProtectionEnabled) { Add-Finding High 'Defender' 'RealTimeProtection' 'Real-time protection disabled' }
    if (-not $st.IsTamperProtected) { Add-Finding Medium 'Defender' 'TamperProtection' 'Tamper protection off' }
    $pref = Get-MpPreference -ErrorAction SilentlyContinue
    $ex = @()
    foreach ($t in 'ExclusionPath','ExclusionProcess','ExclusionExtension','ExclusionIpAddress') { foreach ($v in @($pref.$t)) { if ($v) {
        $ex += [pscustomobject]@{ Type = $t; Value = $v }
        if ($v -match 'N/A: Must be an administrator') { continue }
        Add-Finding Medium 'Defender' "$t" "Exclusion: $v" } } }
    $threats = @(); try { $threats = Get-MpThreatDetection -ErrorAction Stop | Select-Object DetectionID, ThreatID, InitialDetectionTime, ActionSuccess, Resources, ProcessName } catch {}
    foreach ($t in $threats) { Add-Finding High 'Defender' "Threat $($t.ThreatID)" "Detection at $($t.InitialDetectionTime): $($t.Resources -join ';')" }
    @{ Status = $st; Exclusions = $ex; Detections = $threats; ASRRules = ($pref | Select-Object AttackSurfaceReductionRules_Ids, AttackSurfaceReductionRules_Actions, EnableControlledFolderAccess, PUAProtection) }
}
