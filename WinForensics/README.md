# WinForensics – Live Triage Collector for Windows 11

Read-only PowerShell collection tool for live triage of a single machine. Designed to run straight from a USB stick: output is written **next to the script** (`.\Output\<HOST>_<timestamp>\`) by default, with a progress bar while collectors run.

Compatible with Windows PowerShell 5.1 (built into Windows 11) and PowerShell 7+.

> **Status.** Syntax-checked (PowerShell parser) and small offline tests only. **Not yet run on a real Windows 11 endpoint or through CrowdStrike Falcon RTR.** Pilot it on a lab host first. The full operator guide is **docs/KB-WinForensics.md** (also `.html` / `.pdf`). Falcon detail: **docs/RTR.md**.

## 1. Quick start (USB)

1. Copy the `WinForensics` folder to an **exFAT or NTFS** USB stick (FAT32 cannot hold a memory image over 4 GB).
2. Optional: put approved tools in `tools\` (WinPmem, procdump, sqlite3 — nothing is bundled). See `tools\README.txt`.
3. If the folder came from a download, unblock it on the analysis machine first:

```powershell
# Inside the WinForensics folder, on the analysis machine.
Get-ChildItem -Recurse | Unblock-File
```

4. On the target, double-click **`Run-Forensics.bat`** and accept the UAC prompt.
5. Open `Output\<HOST>_<timestamp>\report.html` on your **analysis machine**.

```powershell
# Default full collection (the .bat self-elevates and forwards arguments).
Run-Forensics.bat

# From an already elevated prompt.
powershell -NoProfile -ExecutionPolicy Bypass -File .\Invoke-WinForensics.ps1
```

**Run as Administrator.** Without admin the tool warns and continues, but the Security event log, BitLocker, Secure Boot, other users' hive data and some process details will be missing. `-ExecutionPolicy Bypass` applies only to that process.

## 2. Common commands

```powershell
# Quick triage (no hashing/signatures, 1 day of events, smaller browser cap).
Run-Forensics.bat -Quick

# Narrow scope.
.\Invoke-WinForensics.ps1 -Quick -Modules SystemInfo,Processes,Network,ScheduledTasks,RegistryPersistence

# Full collection with RAM image and timeline (tools\ must contain WinPmem; stick large enough for RAM + 10%).
Run-Forensics.bat -CaptureMemory -Timeline -LoadUserHives

# Custom evidence location.
.\Invoke-WinForensics.ps1 -Timeline -OutputPath E:\Cases\IR-042

# Browsers only, last 7 days, keep hashed raw DBs (sensitive).
.\Invoke-WinForensics.ps1 -Modules Browsers -BrowserDays 7 -BrowserRawCopy -LoadUserHives

# Inventory/extensions/policies only — no history, cookies, logins or WebCache copy.
.\Invoke-WinForensics.ps1 -SkipBrowserHistory

# Zip the case folder locally (memory\ is left out of the zip).
.\Invoke-WinForensics.ps1 -Timeline -Zip
```

## 3. Parameters

All parameters from `Invoke-WinForensics.ps1` (v1.5.0). `-Modules` **overrides** `-Stage`. Memory is not a `-Modules` name; use `-CaptureMemory` or `-Stage Memory`. Full descriptions and examples: KB section 5.

| Parameter | Default | Description |
|---|---|---|
| `-OutputPath` | `<script>\Output` (RTR: `C:\Windows\Temp\WinForensics`) | Base output folder |
| `-Modules` | all for the chosen stage | Subset of collectors (comma-separated) |
| `-Stage` | `All` | `All`, `Memory`, `Stage1` (volatile), `Stage2` (persistence), `Stage3` (logs, browsers + timeline) |
| `-SkipEventLogs` | off | Skip the EventLogs collector |
| `-Quick` | off | No hashing/signatures/firewall rules; 1 day/200 events; 50 LNKs/user; 500 browser history rows/profile |
| `-CaptureMemory` | off | RAM image via a tool in `tools\` (runs first; only with All / Memory / Stage1) |
| `-ProcessDumps` | (none) | Names/PIDs to dump with Sysinternals procdump (only if present in `tools\`) |
| `-ToolsPath` | `<script>\tools` (RTR: `<OutputPath>\tools`) | WinPmem / DumpIt / procdump / sqlite3 folder |
| `-Timeline` | off (on with Stage3) | Merged `timeline.csv` + Timeline section in the report |
| `-RTR` | auto (SYSTEM + non-interactive) | No progress; output in `C:\Windows\Temp\WinForensics`; zip + compact stdout |
| `-Resume` / `-ResumeFolder` | off | Reuse newest / a given case folder; skip collectors that already have state |
| `-LoadUserHives` | off | Also read logged-off users' registry (loads a *copy* of NTUSER.DAT, unloads after) |
| `-Detach` | off | Hidden background `powershell.exe`; poll `status.txt` (RTR child lifetime unverified) |
| `-Zip` / `-NoZip` | off / off (RTR always zips unless `-NoZip`) | Force or suppress the results zip (`memory\`, `state\`, `status.txt` excluded) |
| `-Cleanup` | off | Delete the work folder only if the path ends in `\WinForensics`; unload leftover hives |
| `-NoBrowserData` | off | Skip the Browsers collector |
| `-SkipBrowserHistory` | off | Inventory/extensions/policies/settings/BHOs only |
| `-BrowserRawCopy` | off | Also copy browser SQLite DBs (and Firefox logins.json) to `browsers\raw\` (sensitive) |
| `-BrowserDays` | 30 | History/downloads/TypedURLs look-back in days |

`-Cleanup` refuses the default USB path (`...\WinForensics\Output`). That is intended. Stage2/Stage3 auto-reuse a case folder for the same host from the last 12 hours; `-Resume` forces it. Resume skips any collector that already has `state\<Module>.xml`, including errors — retry with `-Resume -Modules EventLogs`.

## 4. Collectors (`modules\*.ps1`)

22 collectors: SystemInfo, Processes, Network, Users, Shares, Defender, Firewall, BitLocker (Stage1); RegistryPersistence, Services, ScheduledTasks, StartupFolders, WMIPersistence, Drivers, Applications, USBHistory (Stage2); EventLogs, Prefetch, RecentFiles, PSHistory, Browsers (Stage3); plus optional MemoryCapture.

Each runs in try/catch with timing; one failing collector never stops the run. What each file contains, key fields and heuristics: **KB section 6**.

## 5. Memory, browsers, timeline

**Memory (`-CaptureMemory`).** PowerShell cannot read physical RAM. Place WinPmem from https://github.com/Velocidex/WinPmem/releases in `tools\` (DumpIt and Magnet RAM Capture are also detected; Magnet is best-effort). Requires admin; checks free space ≥ 1.1 × RAM; writes `<case>\memory\<HOST>_mem.raw` and SHA256 in `data\MemoryCapture_Acquisition.csv`. The image is in the manifest but **not** in the zip. `-ProcessDumps lsass,1234` uses only procdump (comsvcs/rundll32 MiniDump is not used). Dumping lsass will likely alert EDR; coordinate first.

**Browsers.** Chromium family, Firefox, Internet Explorer and legacy Edge, for every profile under `C:\Users\*`. Parsed output never includes cookie values, passwords, payment cards or session tokens. Optional `sqlite3.exe` in `tools\` (https://www.sqlite.org/download.html); otherwise raw DBs are copied to `browsers\raw\` (sensitive). IE/legacy Edge visit history in `WebCacheV01.dat` is **raw-copied only** (not parsed); use NirSoft BrowsingHistoryView or ESEDatabaseView offline (not bundled). Processes are never killed to unlock the file. Caps: 5000 history rows/profile (500 with `-Quick`), last 30 days (`-BrowserDays`).

**Timeline (`-Timeline` or Stage3).** Merges event logs, prefetch, recent files, tasks, USB, app installs, user logons, startup items, OS install/boot/hotfixes, and browser visits, downloads, extension times and IE TypedURLs into `timeline.csv` (local host time, newest first). The report shows up to 5000 rows with a source dropdown and search.

Details: KB sections 7–9.

## 6. Output and evidence

```
<HOST>_<timestamp>\
  report.html            dashboard, findings, collapsible sections, optional timeline/browsers
  data\*.csv / *.json    one pair per dataset; SuspiciousFindings.csv
  collector_status.csv   status + duration per collector
  collection.log  summary.txt  status.txt  manifest_sha256.txt
  timeline.csv           with -Timeline / Stage3
  state\*.xml            resume state (not zipped)
  browsers\raw\          raw DB copies (sensitive)
  memory\                RAM image (not zipped)
<HOST>_<timestamp>.zip   (RTR or -Zip)
```

```powershell
# Verify the manifest after every transfer. No rows from the last line means all files match.
$case = 'E:\Cases\IR-042\HOST01_20261201_140000'
Get-Content "$case\manifest_sha256.txt" | ForEach-Object {
    $hash, $rel = $_ -split '  ', 2
    $now = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $case $rel)).Hash
    [pscustomobject]@{ File = $rel; OK = ($now -eq $hash) }
} | Where-Object { -not $_.OK }

Get-FileHash -Algorithm SHA256 .\HOST01_20261201_140000.zip
Expand-Archive .\HOST01_20261201_140000.zip -DestinationPath .\HOST01_20261201_140000
Start-Process .\HOST01_20261201_140000\report.html
Import-Csv .\HOST01_20261201_140000\data\SuspiciousFindings.csv | Format-Table -AutoSize
```

Findings are heuristics — verify them by hand. Live triage leaves artifacts (PowerShell process, prefetch, 4688/4104, USB entry). Document the time you ran it. Not a replacement for full disk imaging.

## 7. CrowdStrike Falcon RTR

Build the single-file script, upload it as a custom script named `WinForensics`, then for example:

```powershell
powershell -ExecutionPolicy Bypass -File .\build\Build-RTRScript.ps1
# -> rtr\Invoke-WinForensics-RTR.ps1
```

```
runscript -CloudFile="WinForensics" -CommandLine="-Stage Stage1" -Timeout=540
runscript -CloudFile="WinForensics" -CommandLine="-Stage Stage2 -LoadUserHives" -Timeout=540
runscript -CloudFile="WinForensics" -CommandLine="-Stage Stage3 -LoadUserHives" -Timeout=540
get "C:\Windows\Temp\WinForensics\<HOST>_<ts>.zip"
runscript -CloudFile="WinForensics" -CommandLine="-Cleanup" -Timeout=120
```

If a stage times out: `-Resume`, or `-Resume -Modules Browsers`. Memory and detached mode, `put` for tools, and unverified limits (including the reported 4 GB `get` cap) are in **docs/RTR.md**. This path has not been tested in a Falcon tenant.

## Changelog

### Documentation (2026-12-01)
- KB, README and `docs/RTR.md` reorganised with numbered sections, a parameter table, per-collector detail in the KB, and more copy-paste command examples.
### 1.5.0 (2026-11-12)
- Internet Explorer and legacy Edge (EdgeHTML/UWP): TypedURLs/TypedURLsTime, IE version and settings, BHOs/extensions/toolbars, legacy Edge package + data-folder listing, and raw-copy of `WebCacheV01.dat` (+ logs, SHA256) via VSS/`esentutl` or a read-share copy. History inside the ESE database is not parsed on-host (use NirSoft BrowsingHistoryView or ESEDatabaseView offline; not bundled). Unsigned/unknown BHOs and typed URLs to a bare IP are flagged Medium.
### 1.4.0 (2026-11-12)
- Added `Browsers` collector (Chromium family, Firefox, Internet Explorer and legacy Edge): inventory, extensions, policies, settings, history/downloads/cookies/logins metadata. New parameters: `-BrowserDays`, `-SkipBrowserHistory`, `-NoBrowserData`, `-BrowserRawCopy`. Timeline source `Browser`. Privacy: no cookie values, passwords, payment cards, or session tokens in parsed output. Optional `sqlite3.exe` in `tools\` (not bundled; official build from sqlite.org).
### 1.3.0
- RTR mode, staged collection, `-LoadUserHives`, `-Detach`, `-Cleanup`, `-Zip`/`-NoZip`, resume.
