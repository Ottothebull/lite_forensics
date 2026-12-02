# Memory acquisition via external tool in .\tools (PowerShell cannot read physical RAM itself).
function Get-MemoryAdjacentInfo {
    $pf = @(Get-CimInstance Win32_PageFileUsage -ErrorAction SilentlyContinue | Select-Object Name, AllocatedBaseSize, CurrentUsage, PeakUsage, TempPageFile)
    $files = foreach ($n in 'pagefile.sys', 'hiberfil.sys', 'swapfile.sys') {
        $p = Join-Path "$env:SystemDrive\" $n
        $i = Get-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue
        [pscustomobject]@{ File = $p; Present = [bool]$i; SizeMB = $(if ($i) { [math]::Round($i.Length / 1MB, 1) }); Modified = $(if ($i) { $i.LastWriteTime }) }
    }
    $hib = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Power' -ErrorAction SilentlyContinue).HibernateEnabled
    $mm = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management' -ErrorAction SilentlyContinue
    $cfg = [pscustomobject]@{ HibernateEnabled = $hib; ClearPageFileAtShutdown = $mm.ClearPageFileAtShutdown; PagingFiles = ($mm.PagingFiles -join ';') }
    @{ PageFileUsage = $pf; MemoryFiles = $files; MemoryConfig = $cfg }
}
function Invoke-CollectorMemoryCapture {
    param([string]$OutDir, [string]$ToolsDir, [string[]]$ProcessDumps)
    $log = @()
    $os = Get-CimInstance Win32_OperatingSystem
    $ramBytes = [int64](Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory
    $drive = (Resolve-Path $OutDir).Path.Substring(0, 2)
    $free = [int64]((Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$drive'").FreeSpace)
    $res = Get-MemoryAdjacentInfo
    $memDir = Join-Path $OutDir 'memory'; New-Item -ItemType Directory -Path $memDir -Force | Out-Null
    $tool = $null
    $cands = @(Get-ChildItem -Path $ToolsDir -Recurse -File -Include *.exe -ErrorAction SilentlyContinue)
    foreach ($pat in '(?i)winpmem', '(?i)^dumpit', '(?i)magnet|^mrc') { $tool = $cands | Where-Object { $_.Name -match $pat } | Select-Object -First 1; if ($tool) { break } }
    $info = [ordered]@{ Tool = ''; ToolVersion = ''; ToolSHA256 = ''; Image = ''; ImageSizeMB = $null; ImageSHA256 = ''; RAM_GB = [math]::Round($ramBytes / 1GB, 2); FreeSpace_GB = [math]::Round($free / 1GB, 2); Started = ''; Finished = ''; ExitCode = $null; Status = '' }
    if (-not $Global:WF.IsAdmin) { $info.Status = 'Skipped: memory acquisition requires Administrator' }
    elseif (-not $tool) { $info.Status = "Skipped: no acquisition tool found in $ToolsDir (see README / docs\RTR.md - WinPmem)"; Write-Warning $info.Status }
    elseif ($free -lt ($ramBytes * 1.1)) { $info.Status = "Skipped: insufficient free space on $drive ($($info.FreeSpace_GB) GB free, RAM $($info.RAM_GB) GB)"; Write-Warning $info.Status }
    else {
        $info.Tool = $tool.FullName; $info.ToolVersion = $tool.VersionInfo.FileVersion; $info.ToolSHA256 = (Get-FileHash -LiteralPath $tool.FullName).Hash
        $img = Join-Path $memDir ("{0}_mem.raw" -f $env:COMPUTERNAME); $info.Image = $img
        if ($tool.Name -match '(?i)go-winpmem') { $args2 = @('acquire', "`"$img`"") }
        elseif ($tool.Name -match '(?i)winpmem') { $args2 = @("`"$img`"") }
        elseif ($tool.Name -match '(?i)dumpit') { $img = [IO.Path]::ChangeExtension($img, '.dmp'); $info.Image = $img; $args2 = @('/OUTPUT', "`"$img`"", '/QUIET') }
        else { $args2 = @('/accepteula', '/go', '/silent'); Write-Warning 'Magnet RAM Capture CLI is best-effort; image may be written to the tool folder.' }
        Write-Status "Acquiring memory with $($tool.Name) -> $img (this can take several minutes)" Yellow
        $info.Started = (Get-Date).ToString('o')
        try { $p = Start-Process -FilePath $tool.FullName -ArgumentList $args2 -WorkingDirectory $memDir -Wait -PassThru -NoNewWindow -RedirectStandardOutput (Join-Path $memDir 'tool_stdout.txt') -RedirectStandardError (Join-Path $memDir 'tool_stderr.txt'); $info.ExitCode = $p.ExitCode } catch { $info.Status = "Error: $($_.Exception.Message)" }
        $info.Finished = (Get-Date).ToString('o')
        if (-not (Test-Path -LiteralPath $img)) { $alt = Get-ChildItem $memDir, $tool.DirectoryName -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -match '(?i)\.(raw|dmp|mem|aff4)$' -and $_.LastWriteTime -gt [datetime]$info.Started } | Select-Object -First 1; if ($alt) { $img = $alt.FullName; $info.Image = $img } }
        if (Test-Path -LiteralPath $img) {
            Write-Status 'Hashing memory image (SHA256)...'
            $info.ImageSizeMB = [math]::Round((Get-Item -LiteralPath $img).Length / 1MB, 1); $info.ImageSHA256 = (Get-FileHash -LiteralPath $img -Algorithm SHA256).Hash
            if (-not $info.Status) { $info.Status = 'OK' }
        } elseif (-not $info.Status) { $info.Status = "Error: image not produced (exit $($info.ExitCode))" }
    }
    Write-Log "MemoryCapture: $($info.Status) Tool=$($info.Tool) Ver=$($info.ToolVersion)"
    $res.Acquisition = [pscustomobject]$info
    # Optional process dumps - only via Sysinternals procdump (no comsvcs/rundll32 MiniDump: AV-flagged)
    if ($ProcessDumps) {
        $pd = $cands | Where-Object { $_.Name -match '^(?i)procdump64?\.exe$' } | Sort-Object Name -Descending | Select-Object -First 1
        $dumps = @()
        if (-not $pd) { Write-Warning 'ProcessDumps requested but procdump.exe not found in tools\ - skipped.' }
        else {
            $dd = Join-Path $memDir 'procdumps'; New-Item -ItemType Directory $dd -Force | Out-Null
            foreach ($t in $ProcessDumps) {
                $pids = if ($t -match '^\d+$') { @([int]$t) } else { @(Get-Process -Name ($t -replace '\.exe$', '') -ErrorAction SilentlyContinue | ForEach-Object Id) }
                foreach ($id in $pids) {
                    $before = @(Get-ChildItem $dd -File | ForEach-Object FullName)
                    $p = Start-Process $pd.FullName -ArgumentList '-accepteula', '-ma', $id, "`"$dd`"" -Wait -PassThru -NoNewWindow -RedirectStandardOutput (Join-Path $dd "procdump_$id.log") -RedirectStandardError (Join-Path $dd "procdump_$id.err")
                    $new = Get-ChildItem $dd -File | Where-Object { $before -notcontains $_.FullName }
                    foreach ($n in $new) { $dumps += [pscustomobject]@{ Target = $t; PID = $id; File = $n.Name; SizeMB = [math]::Round($n.Length / 1MB, 1); SHA256 = (Get-FileHash -LiteralPath $n.FullName).Hash; ExitCode = $p.ExitCode } }
                    if (-not $new) { $dumps += [pscustomobject]@{ Target = $t; PID = $id; File = ''; SizeMB = 0; SHA256 = ''; ExitCode = $p.ExitCode } }
                }
            }
        }
        $res.ProcessDumps = $dumps
    }
    $res
}
