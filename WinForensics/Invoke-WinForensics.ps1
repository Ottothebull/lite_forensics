<#
.SYNOPSIS
  WinForensics - read-only live triage collector for Windows 11 (Windows PowerShell 5.1 / PowerShell 7).
.DESCRIPTION
  Interactive/USB mode: output next to the script (.\Output\<HOST>_<ts>), progress bar, HTML report.
  CrowdStrike Falcon RTR mode (-RTR, or auto when running as SYSTEM non-interactively):
  no progress/colours, output to C:\Windows\Temp\WinForensics\<HOST>_<ts>, results zipped,
  compact summary + zip path printed to stdout. Supports -Stage / -Resume / -Detach to fit RTR timeouts.
  See README.md and docs\RTR.md.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\Invoke-WinForensics.ps1 -Timeline
.EXAMPLE
  runscript -CloudFile="WinForensics" -CommandLine="-Stage Stage1" -Timeout=540
#>
[CmdletBinding()]
param(
    [string]$OutputPath,
    [string[]]$Modules,
    [ValidateSet('All', 'Memory', 'Stage1', 'Stage2', 'Stage3')][string]$Stage = 'All',
    [switch]$SkipEventLogs,
    [switch]$Quick,
    [switch]$CaptureMemory,
    [string[]]$ProcessDumps,
    [string]$ToolsPath,
    [switch]$Timeline,
    [switch]$RTR,
    [switch]$Resume,
    [string]$ResumeFolder,
    [switch]$LoadUserHives,
    [switch]$Detach,
    [switch]$Zip,
    [switch]$NoZip,
    [switch]$Cleanup,
    [switch]$NoBrowserData,
    [switch]$SkipBrowserHistory,
    [switch]$BrowserRawCopy,
    [int]$BrowserDays = 30
)
Set-StrictMode -Off
$ErrorActionPreference = 'Continue'
$WFVersion = '1.5.0'
$WF_Inlined = $false

#region WF-MODULES
# (Multi-file mode) load all modules from .\modules. build\Build-RTRScript.ps1 replaces this region with inlined module code.
$__root = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
foreach ($__f in @(Get-ChildItem -Path (Join-Path $__root 'modules') -Filter '*.ps1' -ErrorAction SilentlyContinue | Sort-Object Name)) { . $__f.FullName }
#endregion WF-MODULES

$ScriptRoot = $null
if ($PSScriptRoot) { $ScriptRoot = $PSScriptRoot } elseif ($MyInvocation.MyCommand.Path) { $ScriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path }

# powershell -File / RTR -CommandLine pass "a,b" as one string -> split
if ($Modules) { $Modules = @($Modules | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
if ($ProcessDumps) { $ProcessDumps = @($ProcessDumps | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }

# ---- Mode detection -------------------------------------------------------
$IsSystem = $false
try { $IsSystem = ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -eq 'S-1-5-18') } catch {}
$IsRTR = [bool]$RTR
if (-not $IsRTR -and $IsSystem -and -not [Environment]::UserInteractive) { $IsRTR = $true }
if ($IsRTR) { $ProgressPreference = 'SilentlyContinue'; $ConfirmPreference = 'None' }
function Write-Status([string]$Message, [string]$Color = 'Gray') {
    # In RTR write straight to stdout (never into the pipeline, so collector return values stay clean)
    if ($IsRTR) { [Console]::Out.WriteLine($Message) } else { Write-Host $Message -ForegroundColor $Color }
}

if (-not $OutputPath) {
    if ($IsRTR -or -not $ScriptRoot) { $OutputPath = Join-Path $env:SystemRoot 'Temp\WinForensics' } else { $OutputPath = Join-Path $ScriptRoot 'Output' }
}
if (-not $ToolsPath) {
    if ($IsRTR -or -not $ScriptRoot) { $ToolsPath = Join-Path $OutputPath 'tools' } else { $ToolsPath = Join-Path $ScriptRoot 'tools' }
}
$HiveWorkDir = Join-Path $env:SystemRoot 'Temp\WF_hivework'

# ---- Cleanup --------------------------------------------------------------
if ($Cleanup) {
    foreach ($k in @(Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -like 'WF_*' })) {
        [gc]::Collect(); & reg.exe unload "HKU\$($k.PSChildName)" 2>&1 | Out-Null
        Write-Status "Unloaded leftover hive HKU\$($k.PSChildName): exit $LASTEXITCODE"
    }
    if (Test-Path -LiteralPath $HiveWorkDir) { Remove-Item -LiteralPath $HiveWorkDir -Recurse -Force -ErrorAction SilentlyContinue }
    $full = [IO.Path]::GetFullPath($OutputPath).TrimEnd('\')
    if ($full -notmatch '(?i)[\\/]WinForensics$') { Write-Status "Cleanup refused: '$full' must end with \WinForensics (only the tool's own work folder is deleted)."; return }
    if (Test-Path -LiteralPath $full) { Remove-Item -LiteralPath $full -Recurse -Force -ErrorAction SilentlyContinue }
    Write-Status ("Cleanup: {0} removed={1}" -f $full, (-not (Test-Path -LiteralPath $full)))
    return
}

$isWin = ($env:OS -eq 'Windows_NT')
if (-not $isWin) { Write-Warning 'This tool is intended for Windows. Most collectors will fail on this OS.' }
$IsAdmin = $false
try { $IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch {}
if (-not $IsAdmin) { Write-Warning 'Not running as Administrator: Security log, BitLocker, some registry/process data will be missing. Continuing with reduced scope.' }

# ---- Case folder (new / resume) -------------------------------------------
$OutDir = $null
if ($ResumeFolder) { $OutDir = $ResumeFolder }
elseif ($Resume -or $Stage -in 'Stage2', 'Stage3') {
    $prev = Get-ChildItem -Path $OutputPath -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -like "$($env:COMPUTERNAME)_*" -and (Test-Path (Join-Path $_.FullName 'state')) } | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($prev -and ($Resume -or $prev.LastWriteTime -gt (Get-Date).AddHours(-12))) { $OutDir = $prev.FullName }
    elseif ($Resume) { Write-Warning "No previous case folder under $OutputPath - starting a new one." }
}
$Resuming = [bool]$OutDir -and (Test-Path (Join-Path $OutDir 'state'))
if (-not $OutDir) { $OutDir = Join-Path $OutputPath ("{0}_{1}" -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd_HHmmss')) }
$DataDir = Join-Path $OutDir 'data'; $StateDir = Join-Path $OutDir 'state'
New-Item -ItemType Directory -Path $DataDir, $StateDir -Force | Out-Null
$LogFile = Join-Path $OutDir 'collection.log'
$StatusFile = Join-Path $OutDir 'status.txt'
function Write-Log([string]$m) { $l = "[{0}] {1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $m; Add-Content -Path $LogFile -Value $l; Write-Verbose $l }

# ---- Detach: relaunch in a background process and return immediately ------
if ($Detach) {
    $self = $null
    if ($WF_Inlined) {
        $self = Join-Path $OutputPath 'WinForensics-RTR-run.ps1'
        if ($PSCommandPath -and (Test-Path -LiteralPath $PSCommandPath)) { Copy-Item -LiteralPath $PSCommandPath -Destination $self -Force }
        elseif ($MyInvocation.MyCommand.ScriptBlock) { Set-Content -Path $self -Value $MyInvocation.MyCommand.ScriptBlock.ToString() -Encoding UTF8 }
        else { $self = $null }
    } elseif ($PSCommandPath) { $self = $PSCommandPath }
    if (-not $self) { Write-Status 'Detach failed: cannot locate own script text. Run without -Detach (use -Stage).'; return }
    $argList = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', "`"$self`"")
    foreach ($kv in $PSBoundParameters.GetEnumerator()) {
        if ($kv.Key -in 'Detach', 'Resume', 'ResumeFolder', 'RTR') { continue }
        if ($kv.Value -is [System.Management.Automation.SwitchParameter]) { if ($kv.Value.IsPresent) { $argList += "-$($kv.Key)" } }
        elseif ($kv.Value -is [array]) { $argList += "-$($kv.Key)"; $argList += (@($kv.Value) -join ',') }
        else { $argList += "-$($kv.Key)"; $argList += "`"$($kv.Value)`"" }
    }
    $argList += '-ResumeFolder', "`"$OutDir`""
    if ($IsRTR) { $argList += '-RTR' }
    Set-Content -Path $StatusFile -Value "QUEUED $(Get-Date -Format o)"
    $p = Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe') -ArgumentList $argList -WindowStyle Hidden -PassThru
    Write-Log "Detached child PID $($p.Id): $($argList -join ' ')"
    Write-Status "WinForensics $WFVersion detached (PID $($p.Id)) Stage=$Stage"
    Write-Status "Case folder: $OutDir"
    Write-Status "Poll: cat `"$StatusFile`"   (DONE line contains zip path)"
    return
}

Set-Content -Path $StatusFile -Value "RUNNING Stage=$Stage PID=$PID started $(Get-Date -Format o)"
Write-Log "WinForensics $WFVersion start: Stage=$Stage RTR=$IsRTR Admin=$IsAdmin System=$IsSystem Resume=$Resuming Inlined=$WF_Inlined PS=$($PSVersionTable.PSVersion)"

# Shared context + findings
$Global:WF = [ordered]@{ IsAdmin = $IsAdmin; Quick = [bool]$Quick; SkipEventLogs = [bool]$SkipEventLogs; IsRTR = $IsRTR; Findings = New-Object System.Collections.ArrayList; UserHives = @(); OutDir = $OutDir; ToolsPath = $ToolsPath; BrowserDays = $(if ($BrowserDays -gt 0) { $BrowserDays } else { 30 }); SkipBrowserHistory = [bool]$SkipBrowserHistory; BrowserRawCopy = [bool]$BrowserRawCopy }
function Add-Finding {
    param([ValidateSet('High', 'Medium', 'Low')][string]$Severity, [string]$Category, [string]$Item, [string]$Reason)
    [void]$Global:WF.Findings.Add([pscustomobject]@{ Severity = $Severity; Category = $Category; Item = $Item; Reason = $Reason })
}

# ---- Module selection ------------------------------------------------------
$StageMap = [ordered]@{
    Stage1 = @('SystemInfo', 'Processes', 'Network', 'Users', 'Shares', 'Defender', 'Firewall', 'BitLocker')                                  # volatile / quick
    Stage2 = @('RegistryPersistence', 'Services', 'ScheduledTasks', 'StartupFolders', 'WMIPersistence', 'Drivers', 'Applications', 'USBHistory') # persistence
    Stage3 = @('EventLogs', 'Prefetch', 'RecentFiles', 'PSHistory', 'Browsers')                                                               # logs/artifacts (+timeline)
}
$AllModules = @($StageMap.Stage1) + @($StageMap.Stage2) + @($StageMap.Stage3)
switch ($Stage) { 'All' { $order = $AllModules } 'Memory' { $order = @() } default { $order = @($StageMap[$Stage]) } }
if ($Modules) { $order = @($AllModules | Where-Object { $Modules -contains $_ }) }
if ($SkipEventLogs) { $order = @($order | Where-Object { $_ -ne 'EventLogs' }) }
if ($NoBrowserData) { $order = @($order | Where-Object { $_ -ne 'Browsers' }) }
if ($Resuming -and -not $Modules) {
    $skip = @($order | Where-Object { Test-Path (Join-Path $StateDir "$_.xml") })
    if ($skip) { Write-Log "Resume: skipping already collected: $($skip -join ',')"; $order = @($order | Where-Object { $skip -notcontains $_ }) }
}
$doMemory = ($CaptureMemory -or $ProcessDumps -or $Stage -eq 'Memory') -and ($Stage -in 'All', 'Memory', 'Stage1')
$doTimeline = $Timeline -or $Stage -eq 'Stage3'

function Invoke-WFStep {
    param([string]$Name, [scriptblock]$Action)
    $sw = [Diagnostics.Stopwatch]::StartNew(); $status = 'OK'; $err = ''; $datasets = @{}; $f0 = $Global:WF.Findings.Count
    try {
        $datasets = & $Action
        if (-not $datasets) { $datasets = @{} }
        foreach ($k in @($datasets.Keys)) { Export-Dataset -Name "${Name}_$k" -Data $datasets[$k] -Dir $DataDir }
    } catch { $status = 'Error'; $err = $_.Exception.Message; Write-Log "ERROR $Name : $err" }
    $sw.Stop()
    if ($datasets.Acquisition -and $datasets.Acquisition.Status -ne 'OK' -and $status -eq 'OK') { $status = 'Skipped'; $err = $datasets.Acquisition.Status }
    $counts = @{}; foreach ($k in @($datasets.Keys)) { $counts[$k] = @($datasets[$k]).Count }
    $newF = @(); $n = $Global:WF.Findings.Count; if ($n -gt $f0) { $newF = @($Global:WF.Findings[$f0..($n - 1)]) }
    $r = [pscustomobject]@{ Module = $Name; Status = $status; Seconds = [math]::Round($sw.Elapsed.TotalSeconds, 2); Error = $err; Counts = $counts; Data = $datasets; Findings = $newF; CollectedAt = (Get-Date).ToString('o') }
    try { Export-Clixml -InputObject $r -Path (Join-Path $StateDir "$Name.xml") -Depth 5 } catch { Write-Log "WARN state save failed for $Name : $($_.Exception.Message)" }
    Write-Log ("{0} {1} in {2:n1}s" -f $Name, $status, $sw.Elapsed.TotalSeconds)
    $r
}

# ---- Collection --------------------------------------------------------------
$runResults = @()
# Order of volatility: memory first
if ($doMemory) {
    Write-Progress -Activity 'WinForensics live triage' -Status 'Memory capture (runs first)' -PercentComplete 0
    $runResults += Invoke-WFStep -Name 'MemoryCapture' -Action { Invoke-CollectorMemoryCapture -OutDir $OutDir -ToolsDir $ToolsPath -ProcessDumps $ProcessDumps }
}
try {
    if ($LoadUserHives -and $order.Count) {
        if ($IsAdmin) { Mount-OfflineUserHives -WorkDir $HiveWorkDir } else { Write-Warning '-LoadUserHives requires Administrator/SYSTEM - skipped.' }
    }
    $i = 0
    foreach ($m in $order) {
        $i++
        Write-Progress -Activity 'WinForensics live triage' -Status "[$i/$($order.Count)] $m" -PercentComplete ([int](($i - 1) / [Math]::Max(1, $order.Count) * 100))
        if (-not (Get-Command "Invoke-Collector$m" -ErrorAction SilentlyContinue)) { Write-Log "ERROR $m : collector not loaded"; continue }
        $fn = "Invoke-Collector$m"
        $runResults += Invoke-WFStep -Name $m -Action { & $fn }
    }
} finally {
    if (@($Global:WF.UserHives).Count) { Dismount-OfflineUserHives }
}
Write-Progress -Activity 'WinForensics live triage' -Status 'Building report' -PercentComplete 95

# ---- Merge with earlier stages (state\*.xml) -------------------------------
$byName = @{}
foreach ($f in @(Get-ChildItem -Path $StateDir -Filter '*.xml' -ErrorAction SilentlyContinue)) {
    if ($runResults | Where-Object { $_.Module -eq $f.BaseName }) { continue }
    try { $byName[$f.BaseName] = Import-Clixml -Path $f.FullName } catch { Write-Log "WARN cannot load state $($f.Name)" }
}
foreach ($r in $runResults) { $byName[$r.Module] = $r }
$results = @(foreach ($n in @('MemoryCapture') + $AllModules) { if ($byName.ContainsKey($n)) { $byName[$n] } })
$allFindings = @($results | ForEach-Object { @($_.Findings) } | Where-Object { $_ })

$allFindings | Export-Csv -Path (Join-Path $DataDir 'SuspiciousFindings.csv') -NoTypeInformation -Encoding UTF8
$results | Select-Object Module, Status, Seconds, Error, CollectedAt | Export-Csv (Join-Path $OutDir 'collector_status.csv') -NoTypeInformation -Encoding UTF8
$TimelineData = $null
if ($doTimeline) {
    Write-Progress -Activity 'WinForensics live triage' -Status 'Building timeline' -PercentComplete 96
    try { $TimelineData = New-TimelineEvents -Results $results
        $TimelineData | Export-Csv -Path (Join-Path $OutDir 'timeline.csv') -NoTypeInformation -Encoding UTF8
        Write-Log "Timeline: $(@($TimelineData).Count) events"
    } catch { Write-Log "ERROR Timeline : $($_.Exception.Message)" }
}
New-ForensicsReport -Results $results -Findings $allFindings -Path (Join-Path $OutDir 'report.html') -IsAdmin $IsAdmin -Timeline $TimelineData

# ---- SHA256 manifest (excludes internal state) -----------------------------
$manifest = Join-Path $OutDir 'manifest_sha256.txt'
Get-ChildItem -Path $OutDir -Recurse -File | Where-Object { $_.FullName -ne $manifest -and $_.FullName -notlike "$StateDir\*" -and $_.Name -ne 'status.txt' } | ForEach-Object {
    "{0}  {1}" -f (Get-FileHash -Algorithm SHA256 -Path $_.FullName).Hash, $_.FullName.Substring($OutDir.Length + 1)
} | Set-Content -Path $manifest -Encoding UTF8

# ---- Zip (RTR default) -------------------------------------------------------
$zipPath = $null
if (($IsRTR -or $Zip) -and -not $NoZip) {
    Write-Progress -Activity 'WinForensics live triage' -Status 'Compressing' -PercentComplete 98
    $zipPath = "$OutDir.zip"
    if (Test-Path -LiteralPath $zipPath) { Remove-Item -LiteralPath $zipPath -Force }
    $items = @(Get-ChildItem -Path $OutDir | Where-Object { $_.Name -notin 'memory', 'state', 'status.txt' } | ForEach-Object { $_.FullName })
    try { Compress-Archive -Path $items -DestinationPath $zipPath -CompressionLevel Optimal -ErrorAction Stop }
    catch { Write-Log "ERROR zip: $($_.Exception.Message)"; $zipPath = $null }
}
Write-Progress -Activity 'WinForensics live triage' -Completed

# ---- Compact summary ---------------------------------------------------------
$hi = @($allFindings | Where-Object Severity -eq 'High'); $me = @($allFindings | Where-Object Severity -eq 'Medium').Count; $lo = @($allFindings | Where-Object Severity -eq 'Low').Count
$sum = New-Object System.Collections.ArrayList
[void]$sum.Add("WinForensics $WFVersion | $env:COMPUTERNAME | Stage=$Stage | Admin=$IsAdmin | RTR=$IsRTR | PS $($PSVersionTable.PSVersion)")
[void]$sum.Add('Ran: ' + $(if ($runResults) { ($runResults | ForEach-Object { "$($_.Module)=$($_.Status)($([int]$_.Seconds)s)" }) -join ' ' } else { '(nothing new)' }))
$errs = @($results | Where-Object { $_.Status -eq 'Error' })
[void]$sum.Add("Collected total: $($results.Count) modules; errors: $(if ($errs) { ($errs | ForEach-Object Module) -join ',' } else { 'none' })")
$left = @($AllModules | Where-Object { -not $byName.ContainsKey($_) })
if ($left -and $Stage -ne 'All') { [void]$sum.Add("Not yet collected: $($left -join ',')") }
[void]$sum.Add("Findings: High=$($hi.Count) Medium=$me Low=$lo")
foreach ($h in ($hi | Select-Object -First 5)) { $t = "  [H] $($h.Category) | $($h.Item) | $($h.Reason)"; if ($t.Length -gt 160) { $t = $t.Substring(0, 160) + '...' }; [void]$sum.Add($t) }
$mem = $byName['MemoryCapture']
if ($mem -and $mem.Data.Acquisition) {
    $a = $mem.Data.Acquisition
    [void]$sum.Add("Memory: $($a.Status) $($a.Image) $($a.ImageSizeMB) MB SHA256=$($a.ImageSHA256)")
    if ($a.ImageSizeMB -gt 4000) { [void]$sum.Add('  WARNING: image > ~4 GB - RTR get is reported to be limited to 4 GB; use a network share or split the file.') }
}
[void]$sum.Add("Output: $OutDir")
if ($zipPath -and (Test-Path -LiteralPath $zipPath)) {
    $zi = Get-Item -LiteralPath $zipPath
    [void]$sum.Add("Zip: $zipPath ($([math]::Round($zi.Length / 1MB, 1)) MB) SHA256=$((Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash)")
    [void]$sum.Add("Next: get `"$zipPath`"")
}
$sum | Set-Content -Path (Join-Path $OutDir 'summary.txt') -Encoding UTF8
Set-Content -Path $StatusFile -Value ("DONE {0} zip={1}" -f (Get-Date -Format o), $zipPath)
Write-Log 'Finished.'
if ($IsRTR) { foreach ($l in $sum) { Write-Status $l } }
else { Write-Host ''; foreach ($l in $sum) { Write-Host $l -ForegroundColor $(if ($l -like 'Findings*' -and $hi.Count) { 'Red' } elseif ($l -like 'Output*') { 'Green' } else { 'Gray' }) } }
