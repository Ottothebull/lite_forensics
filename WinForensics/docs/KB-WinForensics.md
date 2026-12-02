# KB: WinForensics – Windows 11 Live Triage Toolkit

**Version:** WinForensics 1.5.0 · **KB date:** Dec 1, 2026 · **Audience:** SOC / Incident Response analysts

> **Status warning.** WinForensics has passed PowerShell parser (syntax) checks and small offline tests. It has **not yet been run on a real Windows 11 endpoint or through CrowdStrike Falcon RTR**. Do a test run on a lab or non-critical machine before using it on a live incident. See [Appendix A: Known limitations](#appendix-a-known-limitations).

This knowledge base is the full operator guide. For a short usage card see `README.md`. For Falcon-only detail see `docs/RTR.md`.

---

## Table of contents

1. [Overview and scope](#1-overview-and-scope)
2. [Requirements and preparation](#2-requirements-and-preparation)
3. [Quick start](#3-quick-start)
4. [Running modes](#4-running-modes)
5. [Parameter reference](#5-parameter-reference)
6. [Collectors](#6-collectors)
7. [Memory capture](#7-memory-capture)
8. [Browsers](#8-browsers)
9. [Timeline](#9-timeline)
10. [Report and findings](#10-report-and-findings)
11. [CrowdStrike Falcon RTR](#11-crowdstrike-falcon-rtr)
12. [Output structure and evidence handling](#12-output-structure-and-evidence-handling)
13. [Troubleshooting](#13-troubleshooting)
14. [FAQ](#14-faq)
- [Appendix A: Known limitations](#appendix-a-known-limitations)
- [Appendix B: Changelog](#appendix-b-changelog)
- [Appendix C: macOS scheduled-task helper](#appendix-c-macos-scheduled-task-helper)
- [Appendix D: Files in the toolkit](#appendix-d-files-in-the-toolkit)

---

## 1. Overview and scope

WinForensics is a **read-only PowerShell live-triage collector** for **one** Windows machine. It is designed to run from a USB stick or through CrowdStrike Falcon Real Time Response (RTR). Windows 11 is the main target. It runs on **Windows PowerShell 5.1** (built into Windows 11) and **PowerShell 7+**. RTR always uses 5.1.

It runs 22 modular collectors (`modules\*.ps1`) and writes, into a timestamped case folder:

- CSV and JSON for every dataset
- a self-contained **HTML report** (dashboard, suspicious findings, collapsible sections, optional timeline and browsers)
- a **SHA256 manifest** of output files
- optional `timeline.csv`, memory image, browser raw copies, and a results zip

**In scope:** live triage of a single host — volatile state, persistence, logs and artifacts, optional RAM capture, browser metadata, a merged timeline, and a heuristic findings list.

**Out of scope:** full disk imaging, MFT/USN journal, SRUM, Amcache/Shimcache parsing, decrypting passwords or cookie values, and multi-host orchestration. It does **not** replace a forensic image when the case may go to legal or HR.

Findings are **heuristic leads, not verdicts**. Verify each one against the raw CSV.

---

## 2. Requirements and preparation

### 2.1 Requirements

| Requirement | Details |
|---|---|
| **Administrator or SYSTEM** | Needed for full results. Without admin the tool warns and continues with less data (no Security log, BitLocker, Secure Boot, memory capture, or `-LoadUserHives`; partial process owners and Appx). `Run-Forensics.bat` asks for elevation on its own. |
| **PowerShell** | Windows PowerShell 5.1 or PowerShell 7+. The `.bat` uses `pwsh` if it is installed, otherwise `powershell`. RTR always uses 5.1. |
| **USB stick** | **exFAT or NTFS**. FAT32 cannot hold files over 4 GB, so a memory image will not fit. Size the stick for RAM plus about 10 percent if you plan to capture memory. |
| **WinPmem** (optional, not bundled) | Needed for `-CaptureMemory`. Official releases: https://github.com/Velocidex/WinPmem/releases (for example `winpmem_mini_x64_rc2.exe` or `go-winpmem_amd64_*.exe`). Place the file in `tools\`. `DumpIt.exe` and `MagnetRAMCapture.exe` are also detected (Magnet support is best-effort). |
| **procdump** (optional, not bundled) | Needed for `-ProcessDumps`. Put Sysinternals `procdump.exe` or `procdump64.exe` in `tools\`. |
| **sqlite3.exe** (optional, not bundled) | Needed to *parse* browser SQLite databases on the host. Official build: https://www.sqlite.org/download.html (sqlite-tools-win-x64 zip). Place `sqlite3.exe` in `tools\`. PSSQLite or `System.Data.SQLite.dll` in `tools\` are also accepted. If none are present, raw databases are copied to `browsers\raw\` for offline analysis (those files may contain secrets). |

Follow your organization's approval for third-party binaries (WinPmem, procdump, sqlite3) before putting them on the stick. Record their SHA256 hashes. WinForensics logs the path, version and hash of any acquisition tool it runs.

### 2.2 USB layout

Copy the whole `WinForensics` folder to the stick, then add optional tools:

```
WinForensics\
  Run-Forensics.bat
  Invoke-WinForensics.ps1
  modules\          22 collectors + _Common, _Report, _Timeline
  tools\            optional binaries (see tools\README.txt) — nothing is bundled
  rtr\              pre-built single-file script for Falcon
  build\            Build-RTRScript.ps1 (rebuilds the RTR script after module changes)
  docs\             this KB, RTR.md
  macOS\            optional helper, not used on Windows
  Output\           created at runtime (case folders). Do not pre-create as a substitute for -OutputPath on a read-only stick.
```

### 2.3 Unblocking files

If the toolkit was downloaded, Windows may mark the scripts as blocked. Unblock them **on the analysis machine** before copying to the USB stick:

```powershell
# Run inside the WinForensics folder on the analysis machine (not on the suspect host).
Get-ChildItem -Recurse | Unblock-File
```

`-ExecutionPolicy Bypass` (used by the `.bat` and the examples below) applies only to that process. Machine policy is not changed.

### 2.4 Preparation checklist

1. Open a case and get approval for live response and, if needed, memory capture or process dumps.
2. Copy the toolkit to an exFAT or NTFS stick. Add approved tools to `tools\` and record their hashes.
3. Unblock files as above if they came from a download.
4. Decide the mode: interactive USB, `-Quick` triage, staged RTR, or a custom `-Modules` set.
5. Plan where evidence will land (`Output\` on the stick, or `-OutputPath` on a writable volume).

---

## 3. Quick start

1. Copy the whole `WinForensics` folder (with `tools\` if needed) to the USB stick.
2. On the target, open the stick and **double-click `Run-Forensics.bat`**. Accept the UAC prompt.
3. Watch the progress bar. At the end a summary shows the findings count and the output path.
4. Open `Output\<HOST>_<yyyyMMdd_HHmmss>\report.html` on your **analysis machine** (not on the suspect host if you can avoid it).

Default full collection (elevated), output next to the script:

```powershell
# Preferred: the .bat self-elevates and forwards arguments.
Run-Forensics.bat
```

```powershell
# Same run, called directly from an already elevated prompt.
powershell -NoProfile -ExecutionPolicy Bypass -File .\Invoke-WinForensics.ps1
```

Quick first look (no hashing or signatures, fewer events, smaller browser cap):

```powershell
# Minutes, lower footprint. Use this while deciding whether to escalate.
Run-Forensics.bat -Quick
```

---

## 4. Running modes

| Mode | How it starts | Output root | Notes |
|---|---|---|---|
| Interactive / USB | `Run-Forensics.bat` or the `.ps1` in a console | `<script>\Output\<HOST>_<ts>` | Progress bar and colours. Zip only if you pass `-Zip`. |
| Elevated | The `.bat` requests UAC; or an already elevated prompt | Same | Required for a complete collection. |
| Quick | `-Quick` | Same | Skips hashing, signatures and firewall rule listing; 1 day / 200 events per ID; 50 recent LNKs per user; 500 browser history rows per profile. |
| Staged | `-Stage Memory`, `Stage1`, `Stage2` or `Stage3` | Same, or RTR temp | Splits work to fit a timeout. `Stage3` also builds the timeline. |
| Resume | `-Resume` or `-ResumeFolder <path>` | Reuses the case folder | Skips collectors that already have `state\<Module>.xml`. Rebuilds the report, timeline, manifest and zip from **all** stages. |
| Detach | `-Detach` | Same | Starts a hidden `powershell.exe` child and returns at once. Poll `status.txt`. Behaviour after RTR `runscript` returns is **unverified**. |
| RTR | `-RTR`, or auto when running as SYSTEM (`S-1-5-18`) and non-interactive | `C:\Windows\Temp\WinForensics\<HOST>_<ts>` | No progress or colours. Always zips unless `-NoZip`. Compact stdout summary. |

**Stage map** (memory is not a named `-Modules` collector; it is controlled with `-CaptureMemory`, `-ProcessDumps` or `-Stage Memory`):

| Stage | Collectors |
|---|---|
| `Memory` | MemoryCapture only (RAM image and optional procdump). Runs first when combined with `All` or `Stage1`. |
| `Stage1` (volatile) | SystemInfo, Processes, Network, Users, Shares, Defender, Firewall, BitLocker |
| `Stage2` (persistence) | RegistryPersistence, Services, ScheduledTasks, StartupFolders, WMIPersistence, Drivers, Applications, USBHistory |
| `Stage3` (logs and artifacts) | EventLogs, Prefetch, RecentFiles, PSHistory, Browsers, and the timeline |
| `All` (default) | Stage1 + Stage2 + Stage3. Add `-CaptureMemory` if you also want a RAM image. |

**Important behaviours**

- **`-Modules` overrides `-Stage`.** The stage list is ignored for which collectors run. Unknown names are dropped silently. Memory still follows the rule below.
- **Memory runs only with `-Stage All`, `Memory` or `Stage1`.** Passing `-CaptureMemory` with `-Stage Stage2` or `Stage3` does not capture RAM.
- **`Stage3` turns the timeline on** even if `-Modules` narrows the collector list (for example `-Stage Stage3 -Modules Browsers`).
- **Automatic resume:** `-Stage Stage2` or `Stage3` reuses the newest `<HOST>_*` case folder under the output root if it has a `state\` directory and was written in the **last 12 hours**. `-Resume` forces reuse of the newest folder even if it is older. `-ResumeFolder` picks one explicitly.
- **Resume skip rule:** a collector is skipped if `state\<Module>.xml` exists. That includes collectors that finished with `Error`. To retry a failed collector, name it: `-Resume -Modules EventLogs`.
- **`-Cleanup` refuses the default USB output root.** Cleanup only deletes a path that ends in `\WinForensics`. On USB the default root is `<stick>\WinForensics\Output`, so cleanup refuses it. That is intended: copy and delete USB evidence by hand.

---

## 5. Parameter reference

These are all of the parameters from the `param()` block of `Invoke-WinForensics.ps1` (v1.5.0). There are no others. The build script `build\Build-RTRScript.ps1` has one parameter, `-OutFile` (default `rtr\Invoke-WinForensics-RTR.ps1`).

Collector names for `-Modules`: `SystemInfo`, `Processes`, `Network`, `Users`, `Shares`, `Defender`, `Firewall`, `BitLocker`, `RegistryPersistence`, `Services`, `ScheduledTasks`, `StartupFolders`, `WMIPersistence`, `Drivers`, `Applications`, `USBHistory`, `EventLogs`, `Prefetch`, `RecentFiles`, `PSHistory`, `Browsers`. Memory is not in this list.

Lists are comma-separated. Spaces after commas are trimmed; in RTR, omit spaces to be safe (`SystemInfo,Processes`).

| Parameter | Default | Description | Example |
|---|---|---|---|
| `-OutputPath` | `<script>\Output` (RTR: `C:\Windows\Temp\WinForensics`) | Base folder. A `<HOST>_<timestamp>` case folder is created inside it. | `-OutputPath E:\Cases\IR-042` |
| `-Modules` | all collectors for the chosen `-Stage` | Run only these collectors. **Overrides `-Stage`.** Unknown names are ignored. | `-Modules SystemInfo,Processes,Network` |
| `-Stage` | `All` | `All`, `Memory`, `Stage1`, `Stage2` or `Stage3`. `Stage3` also builds the timeline. | `-Stage Stage1` |
| `-SkipEventLogs` | off | Leave out the EventLogs collector. | `-SkipEventLogs` |
| `-Quick` | off | No hashing or signature checks; no firewall rule listing; event logs 1 day / 200 per ID (default 7 days / 2000); recent LNKs 50 per user (default 500); browser history cap 500 rows per profile (default 5000). | `-Quick` |
| `-CaptureMemory` | off | Acquire RAM with a tool from the tools folder, **before** any other collector. Only with `-Stage All`, `Memory` or `Stage1`. | `-CaptureMemory` |
| `-ProcessDumps` | (none) | Process names or PIDs to dump with procdump (`-ma`). Also starts the memory step. Requires `procdump.exe` in the tools folder. | `-ProcessDumps lsass,1234` |
| `-ToolsPath` | `<script>\tools` (RTR: `<OutputPath>\tools`) | Folder searched for WinPmem, DumpIt, Magnet, procdump and sqlite3. | `-ToolsPath D:\WF\tools` |
| `-Timeline` | off (on with `Stage3`) | Build `timeline.csv` and the Timeline section in the report. | `-Timeline` |
| `-RTR` | auto | RTR mode: no progress bar or colours, output under `C:\Windows\Temp\WinForensics`, always zips, short stdout summary. Turns on automatically when running as SYSTEM in a non-interactive session. | `-RTR` |
| `-Resume` | off | Reuse the newest `<HOST>_*` case folder and skip collectors that already have state. | `-Resume` |
| `-ResumeFolder` | (none) | Reuse this case folder. | `-ResumeFolder C:\Windows\Temp\WinForensics\HOST01_20261201_140000` |
| `-LoadUserHives` | off | Also read **logged-off** users' registry by loading a *copy* of their `NTUSER.DAT` (admin required; unloaded at the end). | `-LoadUserHives` |
| `-Detach` | off | Relaunch in a hidden background `powershell.exe` and return at once; poll `status.txt`. | `-Detach` |
| `-Zip` | off (on in RTR) | Create `<case>.zip` (leaves out `memory\`, `state\` and `status.txt`). | `-Zip` |
| `-NoZip` | off | Turn off zipping, including in RTR. | `-NoZip` |
| `-Cleanup` | off | Unload leftover `HKU\WF_*` hives, delete `C:\Windows\Temp\WF_hivework` and the output root, **only if that path ends in `\WinForensics`**. Then exits. | `-Cleanup` |
| `-NoBrowserData` | off | Skip the Browsers collector entirely. | `-NoBrowserData` |
| `-SkipBrowserHistory` | off | Inventory, extensions, policies, settings, BHOs and the legacy Edge package listing only. No history, downloads, cookie or login metadata, searches, top sites, autofill counts, IE TypedURLs or WebCache copy. | `-SkipBrowserHistory` |
| `-BrowserRawCopy` | off | Also copy browser SQLite databases (and Firefox `logins.json`) into `browsers\raw\` with SHA256, even when they were parsed. **Raw databases may contain cookie values and encrypted passwords.** Automatic fallback when no SQLite engine is present. | `-BrowserRawCopy` |
| `-BrowserDays` | 30 | How far back to read history, downloads and IE TypedURLs, in days. | `-BrowserDays 7` |

### 5.1 Command examples

```powershell
# Quick triage of a few high-value collectors.
Run-Forensics.bat -Quick -Modules SystemInfo,Processes,Network,ScheduledTasks,RegistryPersistence
```

```powershell
# Full collection with RAM image and timeline. Stick must be exFAT/NTFS and large enough for RAM + 10%.
Run-Forensics.bat -CaptureMemory -Timeline -LoadUserHives
```

```powershell
# Browsers only, last 7 days, keep hashed raw database copies (sensitive).
.\Invoke-WinForensics.ps1 -Modules Browsers -BrowserDays 7 -BrowserRawCopy -LoadUserHives
```

```powershell
# Write evidence to a dedicated volume instead of the USB Output folder.
.\Invoke-WinForensics.ps1 -Timeline -OutputPath E:\Cases\IR-2026-042
```

```powershell
# Skip heavy event-log queries during a first pass.
.\Invoke-WinForensics.ps1 -Quick -SkipEventLogs -Timeline
```

```powershell
# Local zip of the results (memory\ is still left out of the zip).
.\Invoke-WinForensics.ps1 -Timeline -Zip
```

```powershell
# Arguments with spaces survive UAC elevation through the .bat.
Run-Forensics.bat -OutputPath "E:\IR Cases\Host 01" -Timeline
```

```powershell
# Rebuild the single-file Falcon script after you change a module (on an analysis machine with PowerShell).
powershell -ExecutionPolicy Bypass -File .\build\Build-RTRScript.ps1
```

---

## 6. Collectors

Each collector lives in `modules\<Name>.ps1`, runs inside try/catch with timing, and is written to `data\<Name>_<Dataset>.csv` and `.json`. One failing collector never stops the run. MemoryCapture is optional and is documented fully in [section 7](#7-memory-capture). Browsers is documented fully in [section 8](#8-browsers).

### 6.1 SystemInfo

**What it collects.** OS build and UBR, install date, uptime, last boot, BIOS, TPM, Secure Boot, time zone, and installed hotfixes.

**Output files.** `data\SystemInfo_Summary.csv`, `data\SystemInfo_HotFixes.csv`.

**Key fields.** ComputerName, Domain, Manufacturer, Model, OS, Version, DisplayVersion, Build, InstallDate, LastBoot, UptimeHours, TimeZone, CollectedAtUTC, BIOSVendor, BIOSVersion, BIOSSerial, SecureBoot, TPMPresent, TPMEnabled; hotfix ID and installed-on date.

**Heuristics.** Secure Boot off (High/Medium depending on context in the report — flagged when off), no TPM.

**Related switches.** Always in Stage1 / All. Not changed by `-Quick`.

### 6.2 Users

**What it collects.** Local user accounts, group membership, logon sessions, `quser` interactive sessions, and profiles.

**Output files.** `data\Users_LocalUsers.csv`, `Users_LocalGroups.csv`, `Users_LogonSessions.csv`, `Users_InteractiveSessions.csv`, `Users_Profiles.csv`.

**Key fields.** Name, SID, Disabled, PasswordRequired, LastLogon; Group, Members; LogonType, StartTime, Account; profile path.

**Heuristics.** Enabled Guest; non-default local administrators (Low).

**Related switches.** Stage1 / All. `-LoadUserHives` is not required for the profile list (it walks `C:\Users`).

### 6.3 Processes

**What it collects.** Running processes with parent, command line, owner, signature and SHA256.

**Output files.** `data\Processes_Processes.csv`.

**Key fields.** PID, PPID, Parent, Name, Path, CommandLine, Owner, Created, SigStatus, Signer, SHA256.

**Heuristics.** LOLBin-style command lines; system process names from the wrong path; Office or browser spawning a shell; unsigned binaries (Low); user-writable path (Medium).

**Related switches.** Stage1 / All. `-Quick` skips signature and hash checks (SigStatus/SHA256 left empty).

### 6.4 Network

**What it collects.** TCP and UDP connections with owning process, listeners, DNS cache, ARP, IP configuration, the hosts file, and per-user proxy settings.

**Output files.** `data\Network_TCP.csv`, `Network_UDP.csv`, `Network_Listening.csv`, `Network_DNSCache.csv`, `Network_ARP.csv`, `Network_IPConfig.csv`, `Network_HostsFile.csv`, `Network_Proxy.csv`.

**Key fields.** Proto, LocalAddress, LocalPort, RemoteAddress, RemotePort, State, PID, Process; Interface, IPv4, Gateway, DNS; User, ProxyEnable, ProxyServer, AutoConfigURL; hosts Entry.

**Heuristics.** Scripting hosts with outbound connections; suspicious ports; custom hosts entries.

**Related switches.** Stage1 / All.

### 6.5 Shares

**What it collects.** SMB shares, mapped drives and SMB sessions. SMBv1 being enabled is raised as a finding only; it is not a separate CSV.

**Output files.** `data\Shares_Shares.csv`, `Shares_MappedDrives.csv`, `Shares_SmbSessions.csv`.

**Key fields.** Name, Path, Description, Type; mapped drive Name, ProviderName; ClientComputerName, ClientUserName, NumOpens.

**Heuristics.** Non-admin shares (Low); SMBv1 server protocol enabled (Medium).

**Related switches.** Stage1 / All.

### 6.6 Defender

**What it collects.** Microsoft Defender status, exclusions, detections, and ASR / controlled-folder / PUA preferences.

**Output files.** `data\Defender_Status.csv`, `Defender_Exclusions.csv`, `Defender_Detections.csv`, `Defender_ASRRules.csv`.

**Key fields.** RealTimeProtectionEnabled, IsTamperProtected and related status flags; exclusion Type and Value; detection metadata; ASR rule settings.

**Heuristics.** Real-time protection off (High); tamper protection off (Medium); exclusions and detections.

**Related switches.** Stage1 / All.

### 6.7 Firewall

**What it collects.** Profile state and, unless `-Quick`, custom (ungrouped) inbound allow rules.

**Output files.** `data\Firewall_Profiles.csv`, `Firewall_CustomInboundAllowRules.csv`.

**Key fields.** Name, Enabled, DefaultInboundAction, DefaultOutboundAction, LogAllowed, LogBlocked; rule Name, Profile, Program, Protocol, LocalPort.

**Heuristics.** A disabled profile is High.

**Related switches.** Stage1 / All. `-Quick` skips the rule listing.

### 6.8 BitLocker

**What it collects.** Volume protection state, method, percentage and protectors.

**Output files.** `data\BitLocker_Volumes.csv`.

**Key fields.** Mount, VolumeType, Protection, Status, Method, Percent, Protectors.

**Heuristics.** Operating-system volume not protected (Medium). Requires admin.

**Related switches.** Stage1 / All.

### 6.9 RegistryPersistence

**What it collects.** Run and RunOnce (HKLM and every loaded user hive), Winlogon, Image File Execution Options, AppInit_DLLs, LSA, WDigest, shell extensions and BHOs, and service ImagePath / ServiceDll from the registry.

**Output files.** `data\RegistryPersistence_Autoruns.csv`, `RegistryPersistence_ServiceRegistry.csv`, `RegistryPersistence_UserHivesScanned.csv`.

**Key fields.** Key, Name, Value, Type; Service, ImagePath, ServiceDll, Start, Type.

**Heuristics.** LOLBin or encoded autoruns; non-default Shell or Userinit; IFEO Debugger; AppInit DLLs; WDigest `UseLogonCredential=1`.

**Related switches.** Stage2 / All. Use `-LoadUserHives` so logged-off users' Run keys are included.

### 6.10 Services

**What it collects.** All services with binary path, signer and hash, plus a non-Microsoft subset.

**Output files.** `data\Services_Services.csv`, `Services_NonMicrosoft.csv`.

**Key fields.** Name, DisplayName, State, StartMode, StartName, PathName, Binary, NonMicrosoft, UnquotedPath, SigStatus, Signer, SHA256.

**Heuristics.** Unquoted paths, user-writable binary, LOLBin command, missing binary.

**Related switches.** Stage2 / All. `-Quick` skips signature and hash checks.

### 6.11 ScheduledTasks

**What it collects.** All scheduled tasks with actions, triggers, author, RunAs, registration date, and last or next run.

**Output files.** `data\ScheduledTasks_Tasks.csv`, `ScheduledTasks_NonMicrosoft.csv`.

**Key fields.** TaskPath, TaskName, State, Author, RegistrationDate, RunAs, RunLevel, Hidden, Actions, Triggers, last/next run and last result when present.

**Heuristics.** Suspicious actions, user-writable paths, hidden non-Microsoft tasks.

**Related switches.** Stage2 / All.

### 6.12 StartupFolders

**What it collects.** All-users and per-user Startup folder items, `.lnk` targets and hashes.

**Output files.** `data\StartupFolders_Items.csv`.

**Key fields.** Folder, File, Target, Created, Modified, SHA256.

**Heuristics.** Scripts or executables in Startup.

**Related switches.** Stage2 / All.

### 6.13 WMIPersistence

**What it collects.** `root\subscription` event filters, consumers and bindings.

**Output files.** `data\WMIPersistence_Filters.csv`, `WMIPersistence_Consumers.csv`, `WMIPersistence_Bindings.csv`.

**Key fields.** Filter Name, Query; consumer Class, Name, CommandLine, Executable, Script; Filter-to-Consumer binding.

**Heuristics.** Any non-default event consumer is High (`SCM Event Log Consumer` and `BVTConsumer` excluded).

**Related switches.** Stage2 / All.

### 6.14 Drivers

**What it collects.** System drivers with path, signature and SHA256, plus PnP signed-driver information.

**Output files.** `data\Drivers_SystemDrivers.csv`, `Drivers_PnPSignedDrivers.csv`.

**Key fields.** Name, DisplayName, State, StartMode, Path, SigStatus, Signer, SHA256.

**Heuristics.** Running unsigned or invalid driver (High); driver in an unusual path (High).

**Related switches.** Stage2 / All. `-Quick` skips signature and hash checks.

### 6.15 Applications

**What it collects.** Uninstall registry entries (x64, x86, per-user) and Appx packages.

**Output files.** `data\Applications_Installed.csv`, `Applications_Appx.csv`.

**Key fields.** Name, Version, Publisher, InstallDate, InstallLocation, UninstallString, Hive.

**Heuristics.** Installed in the last 14 days (Low); remote-access or dual-use tools; sideloaded Appx.

**Related switches.** Stage2 / All. `-LoadUserHives` adds logged-off users' uninstall keys.

### 6.16 USBHistory

**What it collects.** USBSTOR (first install and last arrival), USB enumeration, MountedDevices, and currently attached PnP devices.

**Output files.** `data\USBHistory_USBSTOR.csv`, `USBHistory_USBDevices.csv`, `USBHistory_MountedDevices.csv`, `USBHistory_PnPCurrent.csv`.

**Key fields.** Device, Serial, FriendlyName, FirstInstall, LastArrival; VidPid, Instance, Description.

**Heuristics.** None by default (feeds the timeline). Your collection stick will appear here — document it.

**Related switches.** Stage2 / All.

### 6.17 EventLogs

**What it collects.** Targeted Windows Event Log queries for the last 7 days (1 day with `-Quick`), up to 2000 events per ID (200 with `-Quick`): Security 4624, 4625, 4688, 4720, 1102; System 104, 7045; PowerShell 4104 (script-block text truncated at 2000 characters).

**Output files.** `data\EventLogs_Logon4624.csv`, `EventLogs_FailedLogon4625.csv`, `EventLogs_ProcessCreate4688.csv`, `EventLogs_UserCreated4720.csv`, `EventLogs_LogCleared1102.csv`, `EventLogs_ServiceInstall7045.csv`, `EventLogs_LogCleared104.csv`, `EventLogs_PSScriptBlock4104.csv`.

**Key fields.** TimeCreated, Id, plus the event's EventData fields (for example TargetUserName, IpAddress, LogonType, CommandLine, ScriptBlockText, ServiceName, ImagePath).

**Heuristics.** Log cleared (High); 20 or more failed logons (Medium); new accounts; suspicious service installs; suspicious script blocks; RDP logons (Low).

**Related switches.** Stage3 / All. `-SkipEventLogs` leaves this collector out. `-Quick` shortens the window and cap. 4688 and 4104 are empty unless the corresponding audit policy is on — that means "not logged", not "nothing happened". Requires admin for the Security log.

### 6.18 Prefetch

**What it collects.** A listing of `.pf` files with created and modified times. Files are **not** parsed (no run count or loaded-module list).

**Output files.** `data\Prefetch_Prefetch.csv`.

**Key fields.** Executable (name derived from the prefetch file name), Name, CreationTime, LastWriteTime, Length.

**Heuristics.** Known offensive or dual-use tool names (mimikatz, psexec, procdump, rclone, and similar) are High.

**Related switches.** Stage3 / All.

### 6.19 RecentFiles

**What it collects.** Recent shortcut (LNK) files, RunMRU, TypedPaths, and Downloads/Desktop files from the last 7 days with Zone.Identifier.

**Output files.** `data\RecentFiles_RecentLnk.csv`, `RecentFiles_RunMRU.csv`, `RecentFiles_TypedPaths.csv`, `RecentFiles_RecentDownloadsDesktop.csv`.

**Key fields.** User, Link, Target, Accessed; RunMRU Name/Value; Folder, File, Size, Modified, ZoneId.

**Heuristics.** None by default (feeds the timeline).

**Related switches.** Stage3 / All. `-Quick` limits recent LNKs to 50 per user (default 500).

### 6.20 PSHistory

**What it collects.** PSReadLine `ConsoleHost_history.txt` for every user profile under `C:\Users`.

**Output files.** `data\PSHistory_History.csv`.

**Key fields.** User, Line, Command.

**Heuristics.** Download cradles, Defender tampering, `vssadmin`, log clearing.

**Related switches.** Stage3 / All.

### 6.21 Browsers

See [section 8](#8-browsers). Stage3 / All. Switches: `-NoBrowserData`, `-SkipBrowserHistory`, `-BrowserRawCopy`, `-BrowserDays`, `-Quick`, `-LoadUserHives`, `-ToolsPath`.

### 6.22 MemoryCapture

See [section 7](#7-memory-capture). Not selected with `-Modules`. Switches: `-CaptureMemory`, `-ProcessDumps`, `-Stage Memory`, `-ToolsPath`.

---

## 7. Memory capture

PowerShell cannot read physical RAM. `-CaptureMemory` looks for an external tool in `tools\` (or `-ToolsPath`). **No tool is bundled.**

Detection order by file name: WinPmem (`winpmem` in the name, including `go-winpmem`), then `DumpIt`, then Magnet RAM Capture (`magnet` or a name starting with `mrc`).

```powershell
# Place an approved WinPmem build in tools\, then capture RAM first and continue with a full collection.
# Image: Output\<HOST>_<ts>\memory\<HOST>_mem.raw  (DumpIt uses .dmp).
Run-Forensics.bat -CaptureMemory -Timeline
```

```powershell
# RAM only, then stop. Useful when you will collect the rest later with -Resume / -Stage Stage1.
.\Invoke-WinForensics.ps1 -Stage Memory
```

```powershell
# Optional process dumps. Coordinate with EDR owners before dumping lsass — this will very likely alert.
# Requires procdump.exe or procdump64.exe in tools\. comsvcs.dll / rundll32 MiniDump is deliberately not used.
.\Invoke-WinForensics.ps1 -CaptureMemory -ProcessDumps lsass,1234
```

**Behaviour**

- Runs **before** every other collector (order of volatility). Requires Administrator. Only with `-Stage All`, `Memory` or `Stage1`.
- Checks free space on the output volume is at least **1.1 × installed RAM**; otherwise it skips and records the reason.
- Image path: `<case>\memory\<HOST>_mem.raw` (DumpIt: `.dmp`). SHA256, tool path, version, hash, start and end time, and exit code go to `data\MemoryCapture_Acquisition.csv`, `collection.log` and `summary.txt`.
- Tool stdout and stderr go to `memory\tool_stdout.txt` and `memory\tool_stderr.txt`.
- Always records pagefile, hiberfil and swapfile presence and sizes, hibernation, and `ClearPageFileAtShutdown` (`MemoryCapture_PageFileUsage.csv`, `MemoryCapture_MemoryFiles.csv`, `MemoryCapture_MemoryConfig.csv`).
- If no tool is found it warns and continues with those adjacent artifacts only. Status in `collector_status.csv` is `Skipped`.
- Process dumps land in `memory\procdumps\` and `data\MemoryCapture_ProcessDumps.csv`.
- The memory image is included in `manifest_sha256.txt` but is **not** put in the results zip. Retrieve it separately.
- Use exFAT or NTFS. FAT32 cannot store a file larger than 4 GB.
- External tool command lines follow the vendors' documentation but have **not been executed** in this environment. Magnet CLI support is best-effort; the image may be written next to the tool.

---

## 8. Browsers

The `Browsers` collector (v1.4.0, extended in v1.5.0) covers, for every folder under `C:\Users\*`:

- **Chromium family:** Chrome, Edge, Brave, Opera / Opera GX, Vivaldi — all `Default` / `Profile N` folders
- **Firefox:** every profile listed in `profiles.ini`
- **Internet Explorer** and **legacy Edge** (EdgeHTML / UWP, package `Microsoft.MicrosoftEdge_8wekyb3d8bbwe`)

**Privacy.** Parsed CSV and JSON **never** contain cookie values, passwords, payment-card data or session tokens. Cookie tables are domain, name, created and expires only. Login tables are origin URL, username and created (Firefox usernames stay encrypted in `logins.json`, so only origin and created are recorded). Autofill and card tables are **counts only**.

**SQLite detection order** (optional, not bundled): (1) `sqlite3.exe` or `sqlite3` in `tools\` / `-ToolsPath`; (2) the `PSSQLite` module if installed; (3) `System.Data.SQLite.dll` in `tools\` or already loaded. If none are present, databases are copied to `browsers\raw\<user>\<browser>\<profile>\` with SHA256 for offline parsing.

Locked databases (browser still running) are copied with a `FileShare.ReadWrite` fallback. Originals are never written. `-BrowserRawCopy` keeps raw copies even when parsing succeeds. **Raw copies may contain secrets** — treat `browsers\raw\` as sensitive evidence.

**Internet Explorer / legacy Edge.** TypedURLs and TypedURLsTime, IE version and settings, BHOs, extensions, toolbars, and the legacy Edge package plus a shallow data-folder listing *are* parsed from the registry and filesystem. Full visit history lives in the ESE file `WebCacheV01.dat`, which is **raw-copied only** (not parsed on the host). Copy methods: admin or SYSTEM uses `esentutl /y /vss`; otherwise a read-share copy. Sidecar `.jfm` / V01 logs and SHA256 go under `browsers\raw\<user>\IE\WebCache\`. If the file is locked and both copy methods fail, the lock is recorded and the file is skipped. **Processes are never killed.** Open the copy offline with NirSoft BrowsingHistoryView or ESEDatabaseView (**not bundled**). VSS / `esentutl /mh` header inspection on the copy only is best-effort and untested on a live Windows host. WebCache is always raw-copied when history is collected, because it is never parsed; `-BrowserRawCopy` still applies to Chromium and Firefox databases.

**Output files.** `data\Browsers_Inventory.csv`, `Browsers_Profiles.csv`, `Browsers_Extensions.csv`, `Browsers_Policies.csv`, `Browsers_Settings.csv`, `Browsers_History.csv`, `Browsers_Downloads.csv`, `Browsers_Searches.csv`, `Browsers_Cookies.csv`, `Browsers_Logins.csv`, `Browsers_TopSites.csv`, `Browsers_AutofillCounts.csv`, `Browsers_RawCopies.csv`, `Browsers_TypedURLs.csv`, `Browsers_BHOs.csv`, `Browsers_IeExtensions.csv`, `Browsers_LegacyEdge.csv`, `Browsers_WebCache.csv`, `Browsers_Status.csv`.

**Heuristics (Medium unless noted).** Off-store or risky-permission extensions (`<all_urls>`, nativeMessaging, debugger, proxy, webRequest, cookies); force-installed extensions; proxy set; executable, script or archive downloads, especially over HTTP or from a raw IP (HTTP/IP often High); paste / file-share / tunnel / Discord CDN URLs; history hosts that are bare IPs; `danger_type` not 0; unsigned or unresolved IE BHOs; IE TypedURL to a bare IP.

```powershell
# Browsers plus the rest of a full run, including logged-off users' TypedURLs and policies.
.\Invoke-WinForensics.ps1 -Timeline -LoadUserHives
```

```powershell
# History and downloads for the last 7 days only (default is 30).
.\Invoke-WinForensics.ps1 -Modules Browsers -BrowserDays 7 -LoadUserHives
```

```powershell
# Inventory, extensions, policies, settings and BHOs only — no history, cookies, logins or WebCache copy.
.\Invoke-WinForensics.ps1 -SkipBrowserHistory
```

```powershell
# Skip the Browsers collector entirely (for example during a tight RTR Stage3).
.\Invoke-WinForensics.ps1 -Stage Stage3 -NoBrowserData
```

Caps: 5000 history rows per profile (500 with `-Quick`), and the `-BrowserDays` window (default 30). Chromium cookies may live under `Network\Cookies`. Some schema variants have fallback queries; very old or very new browsers can still miss columns.

---

## 9. Timeline

`-Timeline` (and any run with `-Stage Stage3`) builds `timeline.csv` and a Timeline section in `report.html`.

**Sources.** EventLog (4624, 4625, 4688, 4720, 1102, 104, 7045, 4104), Prefetch (created/modified), RecentFiles (LNK and downloads), ScheduledTask (registered / last run), USB (first install / last arrival), Application (install dates), Users (logons / profiles), StartupFolder (file times), System (OS install, last boot, hotfixes), and **Browser** (visits, downloads, extension install times, IE TypedURLs).

**Columns.** Timestamp, Source, EventType, Description, Artifact.

Timestamps are **local host time** in `yyyy-MM-dd HH:mm:ss`. Note the host time zone from `SystemInfo_Summary.csv` (`TimeZone`, `CollectedAtUTC`). The CSV is sorted newest first and is complete. The report shows the newest 5,000 rows with a **source** dropdown and a **search** box.

```powershell
# Build the merged timeline as part of a normal USB collection.
Run-Forensics.bat -Timeline
```

How to use it: filter by Source, search for the indicator (user, file name, IP), and work outward from the time of the first High finding. Do not mistake the tool's own `powershell.exe` / `pwsh.exe` process, prefetch and 4104 events for attacker activity — record the time you ran the collection.

---

## 10. Report and findings

Open `report.html` on the analysis machine.

1. **Header.** Host, user, generation time, Admin flag, PowerShell version. A red warning means the run was not elevated and results are incomplete.
2. **Summary cards.** One per collector: row count, status and seconds. A red left border means the collector errored.
3. **Suspicious findings.** High, Medium and Low counters, plus a filterable table sorted by severity.
4. **Timeline** (if built). Source dropdown and full-text search.
5. **Browsers** (if collected). Inventory, extensions, downloads, history and IE TypedURLs / BHOs (open by default), plus policies, settings, cookie and login metadata, IE extensions, legacy Edge, WebCache copy status, and browser-specific findings. A privacy note sits at the top of the section.
6. **Collector details.** Collapsible per collector and dataset. HTML tables cap at **500 rows**; the CSVs are complete.

### 10.1 Severities

Severities are **heuristic leads, not verdicts**. Check each row against the raw dataset.

| Severity | Meaning | Examples | Analyst action |
|---|---|---|---|
| **High** | Strong persistence or attack indicator | IFEO debugger, WMI consumer, non-default Winlogon Shell or Userinit, AppInit DLLs, encoded or LOLBin autoruns, tasks or services, system process name from the wrong path, Office spawning a shell, firewall profile or Defender real-time protection off, Defender detections, event log cleared, unsigned running driver, off-store browser extension with risky permissions, executable or script downloaded over HTTP or from a raw IP | Triage now; consider containment |
| **Medium** | Suspicious or weakening configuration | Defender exclusions, tamper protection off, unquoted service paths, hidden third-party tasks, remote-access tools, hosts file entries, 20 or more failed logons, new accounts, suspicious 4104 script blocks, SMBv1, BitLocker off, off-store or risky-permission extensions, force-installed extensions, browser proxy set, paste / file-share / tunnel / Discord CDN URLs, IP hosts in history, `danger_type` not 0, exe/script/archive downloads over HTTPS, unsigned or unresolved IE BHOs, IE TypedURL to a bare IP | Investigate in context |
| **Low** | Informational or hygiene | Recent installs, non-admin shares, extra local admins, unsigned processes, missing service binaries, RDP logons, no TPM | Review if related to the incident |

Expect false positives: legitimate admin tools, developer machines and sideloaded Appx.

### 10.2 Triage tips

1. Read `collector_status.csv` and `collection.log` first so you know what is missing (`Error`, `Skipped`, or "Not yet collected" in `summary.txt` during staged runs).
2. Work High findings first, then the timeline around those timestamps, then the raw CSV for that collector.
3. For browsers, start with `Browsers_Status.csv` and `Browsers_Extensions.csv` before wading into history.
4. Confirm persistence findings in both the collector CSV and, if needed, a manual registry or task look-up — the tool is a triage aid, not a conviction.

```powershell
# Open the report (on the analysis machine).
Start-Process .\report.html
```

```powershell
# Read findings, highest severity first.
Import-Csv .\data\SuspiciousFindings.csv | Format-Table -AutoSize
```

```powershell
# Inspect one dataset, for example scheduled tasks.
Import-Csv .\data\ScheduledTasks_Tasks.csv | Where-Object { $_.Hidden -eq 'True' } | Format-List
```

---

## 11. CrowdStrike Falcon RTR

RTR runs scripts as **SYSTEM**, non-interactively, with **Windows PowerShell 5.1**, and enforces per-command timeouts. WinForensics has an RTR mode for this. **None of the following has been tested in a Falcon tenant.** Confirm timeouts, `get` size limits and your role permissions in your console before an incident.

RTR mode is on with `-RTR`, and also automatically when the process is `S-1-5-18` (SYSTEM) and `[Environment]::UserInteractive` is false. Pass `-RTR` explicitly anyway. Differences from USB mode are in the table in [section 4](#4-running-modes).

`runscript` and `put` are listed among the RTR *Admin* commands in CrowdStrike's PSFalcon documentation; check what your Falcon role allows.

### 11.1 Build and upload (once)

```powershell
# On an analysis machine, from the WinForensics folder. Writes rtr\Invoke-WinForensics-RTR.ps1
# (all modules inlined, UTF-8 BOM, parse-checked). Rebuild and re-upload whenever modules change.
powershell -ExecutionPolicy Bypass -File .\build\Build-RTRScript.ps1
```

In the Falcon console: *Host setup and management → Response scripts and files* → **Custom scripts** → Create. Name it `WinForensics`, shell type PowerShell, and paste or upload `rtr\Invoke-WinForensics-RTR.ps1`.

Optional Put files: `winpmem_mini_x64_rc2.exe` (https://github.com/Velocidex/WinPmem/releases) and `sqlite3.exe` (https://www.sqlite.org/download.html).

Everything after `-CommandLine=` is passed to the script's parameters. Keep `-Timeout` a little below the API or console wait (for example 540–550 s versus 600 s) so you still get the output. The official command wait range is 1–600 s (CrowdStrike PSFalcon docs).

### 11.2 Staged collection (recommended)

```
# Volatile data. Auto-creates C:\Windows\Temp\WinForensics\<HOST>_<ts>\.
runscript -CloudFile="WinForensics" -CommandLine="-Stage Stage1" -Timeout=540
```

```
# Persistence. Stage2 reuses the newest case folder from the last 12 hours; -Resume makes that explicit.
runscript -CloudFile="WinForensics" -CommandLine="-Stage Stage2 -LoadUserHives" -Timeout=540
```

```
# Logs, browsers and timeline. If this times out, see the resume examples below.
runscript -CloudFile="WinForensics" -CommandLine="-Stage Stage3 -LoadUserHives" -Timeout=540
```

```
# Optional: put sqlite3.exe into the tools folder before Stage3 so history can be parsed on-host.
mkdir C:\Windows\Temp\WinForensics
mkdir C:\Windows\Temp\WinForensics\tools
cd C:\Windows\Temp\WinForensics\tools
put sqlite3.exe
```

```
# Retrieve the results zip (does not contain memory\). Then verify hashes and clean up (section 11.6).
get "C:\Windows\Temp\WinForensics\<HOST>_<ts>.zip"
```

The report, timeline, manifest and zip are rebuilt from **all** completed stages after each run, so the **last** zip holds everything collected so far.

### 11.3 Resume after a timeout

```
# Re-run the same stage; collectors that already have state\<Module>.xml are skipped.
runscript -CloudFile="WinForensics" -CommandLine="-Stage Stage3 -Resume -LoadUserHives" -Timeout=540
```

```
# Retry or run only Browsers (also use this to retry a collector that ended in Error).
runscript -CloudFile="WinForensics" -CommandLine="-Resume -Modules Browsers" -Timeout=540
```

```
# EventLogs only, if that collector is the slow part.
runscript -CloudFile="WinForensics" -CommandLine="-Resume -Modules EventLogs" -Timeout=540
```

```
# Faster Stage3: no hashing, 1 day of events, 500 browser history rows per profile.
runscript -CloudFile="WinForensics" -CommandLine="-Stage Stage3 -Quick -LoadUserHives" -Timeout=540
```

```
# Poll the case from a live-response prompt.
cat "C:\Windows\Temp\WinForensics\<HOST>_<ts>\status.txt"
cat "C:\Windows\Temp\WinForensics\<HOST>_<ts>\summary.txt"
cat "C:\Windows\Temp\WinForensics\<HOST>_<ts>\collection.log"
```

### 11.4 Detached mode (unverified)

Use this when a full run will not fit in the timeout. `-Detach` copies the script to `C:\Windows\Temp\WinForensics\WinForensics-RTR-run.ps1` and starts a hidden child `powershell.exe`. **Unverified:** whether every sensor version lets the child keep running after `runscript` returns. If `status.txt` stays `RUNNING` and `collection.log` stops growing, switch to the staged method.

```
runscript -CloudFile="WinForensics" -CommandLine="-Detach -Timeline -LoadUserHives" -Timeout=60
```

```
cat "C:\Windows\Temp\WinForensics\<HOST>_<ts>\status.txt"
# Values: QUEUED / RUNNING ... / DONE <time> zip=<path>
cat "C:\Windows\Temp\WinForensics\<HOST>_<ts>\summary.txt"
get "C:\Windows\Temp\WinForensics\<HOST>_<ts>.zip"
```

### 11.5 Memory over RTR

```
mkdir C:\Windows\Temp\WinForensics
mkdir C:\Windows\Temp\WinForensics\tools
cd C:\Windows\Temp\WinForensics\tools
put winpmem_mini_x64_rc2.exe
```

```
# Detach so the dump is not killed by the script timeout. Poll status.txt until DONE.
runscript -CloudFile="WinForensics" -CommandLine="-Stage Memory -Detach" -Timeout=60
cat "C:\Windows\Temp\WinForensics\<HOST>_<ts>\status.txt"
```

```
# Without -Detach, only if RAM is small enough to dump and hash within the timeout.
runscript -CloudFile="WinForensics" -CommandLine="-Stage Memory" -Timeout=600
```

```
# The image is not in the zip. Retrieve it separately.
get "C:\Windows\Temp\WinForensics\<HOST>_<ts>\memory\<HOST>_mem.raw"
```

The RTR `get` size limit is **reported** (by third-party sources, including CrowdStrike staff on r/crowdstrike in 2021 and the UAC project's RTR guide) as **4 GB**. It has **not been verified** against CrowdStrike's own documentation (that requires a login). Most Windows 11 machines have more than 4 GB of RAM, so plan another transfer route (a network share or evidence store, or splitting the file). The summary warns when the image is larger than about 4 GB. Falcon's built-in `memdump` / `xmemdump` commands are another option. `get` files are delivered as a password-protected 7z (password `infected`) per the PSFalcon docs.

### 11.6 Cleanup

Do this only after `get` has completed and the hashes are verified.

```
runscript -CloudFile="WinForensics" -CommandLine="-Cleanup" -Timeout=120
```

This unloads leftover `HKU\WF_*` hives and deletes `C:\Windows\Temp\WF_hivework` and the output root, **but only if its path ends in `\WinForensics`**. That covers case folders, zips, the tools folder and the detached script copy. Any other path is refused. Single files can also be removed with RTR `rm "<path>"`.

Logged-off user hives (`-LoadUserHives`): each `NTUSER.DAT` (plus `.LOG1` / `.LOG2`) is **copied** to `C:\Windows\Temp\WF_hivework`, the **copy** is loaded with `reg load HKU\WF_<sid>`, and it is unloaded and deleted at the end of the run (in a `finally` block). The original hive is only read. This briefly adds a key under HKU and runs `reg.exe` (visible in process telemetry).

**What is and is not verified.** Command wait timeout 1–600 s: verified in CrowdStrike PSFalcon docs. Session idle timeout of about 10 minutes, and the 4 GB `get` limit: third-party only. Stdout size limit for `runscript`: unknown; WinForensics keeps stdout to about 10 short lines and writes the full summary to `summary.txt`.

---

## 12. Output structure and evidence handling

```
<HOST>_<yyyyMMdd_HHmmss>\
  report.html              self-contained HTML report (open on the analysis machine)
  data\<Module>_<Dataset>.csv / .json
  data\SuspiciousFindings.csv
  collector_status.csv     Module, Status (OK / Error / Skipped), Seconds, Error, CollectedAt
  timeline.csv             only with -Timeline or Stage3 (plus timeline.json)
  collection.log           timestamped run log (start parameters, per-collector timing, errors)
  summary.txt              compact summary (same as RTR stdout)
  status.txt               QUEUED / RUNNING / DONE marker (not in the manifest or the zip)
  manifest_sha256.txt      "<SHA256>  <relative path>" for every file except state\ and status.txt
  memory\                  RAM image, tool_*.txt, procdumps\  (only with memory capture; not zipped)
  state\*.xml              per-collector state for -Stage / -Resume (not zipped)
  browsers\raw\            raw browser SQLite / logins.json / WebCache (no parser, or -BrowserRawCopy); sensitive
<HOST>_<yyyyMMdd_HHmmss>.zip   (RTR, or -Zip)
```

### 12.1 Extract the zip, open the report, read CSVs

```powershell
# Extract a results zip on the analysis machine.
Expand-Archive -Path .\HOST01_20261201_140000.zip -DestinationPath .\HOST01_20261201_140000
cd .\HOST01_20261201_140000
Start-Process .\report.html
```

```powershell
# RTR get delivers a password-protected 7z (password infected, per PSFalcon docs). Extract, then the zip inside.
# 7z x HOST01_20261201_140000.zip.7z -pinfected
```

### 12.2 Verify hashes

```powershell
# After every transfer, check the case folder against its manifest. No output from the last line means all files match.
$case = 'E:\Cases\IR-2026-042\HOST01_20261201_140000'
Get-Content "$case\manifest_sha256.txt" | ForEach-Object {
    $hash, $rel = $_ -split '  ', 2
    $now = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $case $rel)).Hash
    [pscustomobject]@{ File = $rel; OK = ($now -eq $hash) }
} | Where-Object { -not $_.OK }
```

```powershell
# Compare the zip hash with the SHA256 printed in summary.txt / RTR stdout.
Get-FileHash -Algorithm SHA256 .\HOST01_20261201_140000.zip
```

Notes:

- `report.html`, `timeline.csv` and the manifest are rebuilt on every staged or resume run, so check against the **latest** manifest.
- Files in `memory\` are in the manifest, but they are not in the zip — hash the image file itself.
- `browsers\raw\` can contain cookie values and encrypted password blobs. Restrict access, store it with the case, and do not attach it to tickets or chat.

### 12.3 Chain of custody

**Record for every collection:** case ID, host, analyst; UTC start and end time (`collection.log` and `CollectedAtUTC` in `SystemInfo_Summary.csv`); collection method (USB / RTR) and stick ID; SHA256 of the zip, the memory image, and any third-party tools used; where the evidence is stored.

Hash on the host side (`summary.txt`) and **verify after every transfer**.

**What the tool does not change.** It only reads registry, WMI/CIM, files and event logs, and it writes only into its output folder.

**What it does leave behind** (normal for live response; document it):

- `powershell.exe` / `pwsh.exe` process creation (4688, EDR telemetry), PowerShell 4104 script-block events, and a prefetch entry for PowerShell.
- A USB device entry (USBSTOR, MountedDevices) for the collection stick.
- `-LoadUserHives`: briefly loads a copy of `NTUSER.DAT` under `HKU\WF_<sid>` with `reg.exe`, using `C:\Windows\Temp\WF_hivework`.
- RTR mode: files under `C:\Windows\Temp\WinForensics` until `-Cleanup`.
- Memory capture: the acquisition driver is loaded by WinPmem or DumpIt. `-ProcessDumps lsass` will very likely set off EDR alerts.
- Hashing touches every running binary, which can change last-access times where they are enabled.

### 12.4 Recommended workflow

1. Open a case; get approval for live response and (if needed) memory capture.
2. Pick the method: USB (`Run-Forensics.bat`) or RTR (staged, or detached if you accept the unverified behaviour).
3. Collect volatile data first: memory (optional), then the default order.
4. Record the hashes from `summary.txt`; transfer; **verify the manifest**.
5. Triage `report.html`: High findings first, then the timeline around them, then the raw CSVs.
6. Note the tool's own footprint in the case notes; run `-Cleanup` (RTR) after verification.
7. Escalate to disk imaging or containment as needed.

---

## 13. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| "running scripts is disabled on this system" | Execution policy | Use `Run-Forensics.bat`, or `powershell -NoProfile -ExecutionPolicy Bypass -File .\Invoke-WinForensics.ps1`. Bypass applies to that process only. If Group Policy enforces AllSigned, involve the endpoint team. |
| "file is blocked" / script will not run after a download | Zone.Identifier alternate stream | On the analysis machine, inside the toolkit folder: `Get-ChildItem -Recurse` then pipe to `Unblock-File`. Copy to USB afterwards. |
| Warning "Not running as Administrator"; red banner on the report | The process is not elevated | Re-run via `Run-Forensics.bat` or an elevated prompt. Security log, BitLocker, Secure Boot, memory capture and `-LoadUserHives` need admin. |
| RTR command timed out or produced no output | Script exceeded `-Timeout`, or stdout was dropped | Use stages with `-Timeout=540`. Re-run with `-Resume`, or split with `-Modules`. Add `-Quick`, or try `-Detach` (unverified). Read `status.txt` and `collection.log` with `cat`. |
| 4688 or 4104 CSVs are empty | Audit policy is off | *Audit Process Creation* (and "Include command line in process creation events") and *PowerShell Script Block Logging* must be enabled. Empty means "not logged", not "nothing happened". |
| Memory capture `Status` is `Skipped` | No tool in `tools\` / `-ToolsPath`; free space below 1.1 × RAM; not admin; or FAT32 stick | Put WinPmem in `tools\`, use exFAT or NTFS, run elevated, check `MemoryCapture_Acquisition.csv`. |
| Cannot `get` the memory image | Likely over the unverified 4 GB `get` limit | Copy to a share or evidence store, or split the file. Falcon `memdump` / `xmemdump` is an alternative. |
| `-Modules` seemed to ignore `-Stage` | Expected: `-Modules` overrides the stage list | Omit `-Modules`, or list every collector you want. |
| Arguments with spaces looked wrong after UAC | Elevation dropped them (older launchers) | Current `Run-Forensics.bat` preserves quoted values. If elevation is blocked, call the `.ps1` from an elevated prompt. |
| Stage2 or Stage3 created a new folder | No matching case from the last 12 hours, or different host name | Pass `-Resume` or `-ResumeFolder <path>`. The folder must contain `state\`. |
| `-Cleanup` says "refused" | The output root does not end in `\WinForensics` | This guard is on purpose. The RTR default is accepted. USB `...\WinForensics\Output` is refused — copy and delete evidence by hand. |
| Browser history is empty; Status says no SQLite engine | No `sqlite3.exe` / PSSQLite / System.Data.SQLite | Place `sqlite3.exe` in `tools\` (RTR: `put` under `C:\Windows\Temp\WinForensics\tools`) and re-run, or parse `browsers\raw\` offline. |
| One profile's history is missing | The database was locked and the read-share copy failed | Record the gap from `Browsers_Status.csv`. The collector never kills browser processes. |
| Stage3 timed out after Browsers was added | History parsing is slow on busy profiles | `runscript ... -CommandLine="-Resume -Modules Browsers"`, or `-Quick` / `-SkipBrowserHistory` / `-NoBrowserData`. |
| A failed collector was not retried on `-Resume` | Resume skips any collector that already has `state\<Module>.xml`, including `Error` | Retry it explicitly: `-Resume -Modules EventLogs`. |
| IE / legacy Edge visit history is not in `Browsers_History.csv` | Expected: `WebCacheV01.dat` is not parsed on-host | Use `Browsers_TypedURLs.csv` for typed URLs, and open the hashed copy under `browsers\raw\<user>\IE\WebCache\` with BrowsingHistoryView or ESEDatabaseView (not bundled). |

---

## 14. FAQ

**Does WinForensics collect passwords or cookie values?**
No, not in parsed CSV or JSON. Cookie tables are domain, name, created and expires only. Login tables are origin URL, username and created. Autofill and card tables are counts only. **Raw database copies** (`-BrowserRawCopy`, or the no-parser fallback, plus IE WebCache) *can* contain those secrets. Treat `browsers\raw\` as sensitive. Use `-SkipBrowserHistory` if you do not want history or login metadata, or `-NoBrowserData` to skip the collector.

**Where is Internet Explorer or legacy Edge history?**
Typed URLs are parsed from each loaded user hive (`TypedURLs` / `TypedURLsTime`, FILETIME converted from UTC and shown in local time, filtered by `-BrowserDays`). Full visit history is in `WebCacheV01.dat`, which is raw-copied only. See [section 8](#8-browsers).

**Can I run a subset of collectors?**
Yes: `-Modules SystemInfo,Processes,Network`. That overrides `-Stage`. Memory still needs `-CaptureMemory` or `-Stage Memory`.

**Should I look back 30 days for browsers?**
Yes, 30 is the default. Override with `-BrowserDays 7` (or another positive integer) when you need a tighter window.

**Is there a password-protected output zip?**
Not built in. RTR `get` wraps files in a 7z with password `infected` (PSFalcon docs). For USB collections, apply your evidence-store encryption after you verify the manifest.

**Does this replace disk imaging?**
No. It is live triage. If the case may go to legal or HR, follow your organization's evidence-handling procedure first.

---

## Appendix A: Known limitations

- **Not tested on real Windows 11 or in CrowdStrike Falcon RTR.** It has passed syntax (parser) checks under PowerShell 7.4 and small offline tests only. Run a pilot on a lab host before using it in a live incident.
- **External tool command lines** (WinPmem mini / go-winpmem, DumpIt) follow their documented usage but have not been run. Magnet RAM Capture support is best-effort.
- **`-Detach` after `runscript` returns** is unverified on real sensors.
- **The 4 GB RTR `get` limit** is from third-party sources only, not checked against official CrowdStrike documentation.
- **Event coverage depends on audit policy** (4688, 4104). Collection is capped at 7 days / 2000 events per ID (Quick: 1 day / 200).
- **Prefetch** files are listed only (file times), not parsed (no run count or loaded files).
- **Reporting caps.** HTML tables cap at 500 rows and the timeline at 5,000; the CSVs are complete. Browser history is capped at 5000 rows per profile (500 with `-Quick`) and by `-BrowserDays` (default 30).
- **Browser parsing** needs `sqlite3.exe`, PSSQLite or System.Data.SQLite; otherwise only raw database copies are stored. Chromium cookies may live under `Network\Cookies`. Some schema variants are handled with fallback queries, but very old or very new browser versions can still miss columns. Firefox logins are metadata only (no decrypted username).
- **IE / legacy Edge history in `WebCacheV01.dat` is not parsed on-host** (ESE). See [section 8](#8-browsers).
- **Raw browser database copies contain secrets** and must be handled as sensitive evidence; this is called out in `report.html`, `Browsers_Status.csv` and the README.
- **Not included:** full disk imaging, MFT/USN journal, SRUM, Amcache/Shimcache parsing.
- **Speed:** a full run (hash and signature for every binary) can take several minutes; use `-Quick` or stages under time pressure.
- **Arguments with spaces** are preserved across the `.bat` elevation step (quoted values included).
- **Resume does not retry `Error` collectors** unless you name them with `-Modules`.

---

## Appendix B: Changelog

### Documentation (2026-12-01)

- Reorganised this KB into numbered sections with a table of contents, a parameter table with examples, one subsection per collector, and more copy-paste command examples. README and `docs/RTR.md` were aligned with the same structure and with the v1.5.0 script.

### 1.5.0 (2026-11-12)

- Internet Explorer and legacy Edge (EdgeHTML/UWP): TypedURLs/TypedURLsTime, IE version and settings, BHOs/extensions/toolbars, legacy Edge package and data-folder listing, and raw-copy of `WebCacheV01.dat` (plus logs, SHA256) via VSS / `esentutl` or a read-share copy. History inside the ESE database is not parsed on-host (use NirSoft BrowsingHistoryView or ESEDatabaseView offline; not bundled). Unsigned or unknown BHOs and typed URLs to a bare IP are flagged Medium.

### 1.4.0 (2026-11-12)

- Added the `Browsers` collector (Chromium family, Firefox, Internet Explorer and legacy Edge): inventory, extensions, policies, settings, history/downloads/cookies/logins metadata. New parameters: `-BrowserDays`, `-SkipBrowserHistory`, `-NoBrowserData`, `-BrowserRawCopy`. Timeline source `Browser`. Privacy: no cookie values, passwords, payment cards or session tokens in parsed output. Optional `sqlite3.exe` in `tools\` (not bundled; official build from sqlite.org).

### 1.3.0

- RTR mode, staged collection, `-LoadUserHives`, `-Detach`, `-Cleanup`, `-Zip` / `-NoZip`, resume.

---

## Appendix C: macOS scheduled-task helper

`macOS/list-scheduled-tasks.sh` is a separate, read-only Bash script for macOS hosts. It is **not** part of the Windows collectors and is **not** a substitute for MacForensics (the macOS counterpart of this toolkit).

```bash
# On a Mac, from the macOS folder. Writes scheduled_tasks_<host>_<timestamp>.txt in the current directory.
sudo bash list-scheduled-tasks.sh
```

It covers system info (`sw_vers`, `uname`, current user); launchd plists in user and system LaunchAgents and LaunchDaemons (including `/System/Library`): Label, Program, ProgramArguments and schedule keys; `launchctl list` for the user and system domains; user and root crontabs, `/usr/lib/cron/tabs`, `/etc/crontab`; periodic daily/weekly/monthly scripts and `at` jobs; login/background items (`sfltool dumpbtm`, root only on macOS 13+); System Events login items; installed Shortcuts; and Automator Folder Actions folders.

Without sudo, the sections that need root say so. Personal Shortcuts automations and Calendar alarms cannot be read from the CLI; check them by hand.

---

## Appendix D: Files in the toolkit

| Path | Purpose |
|---|---|
| `Invoke-WinForensics.ps1` | Main script (all parameters in [section 5](#5-parameter-reference)) |
| `Run-Forensics.bat` | Launcher that asks for elevation, forwards arguments, prefers `pwsh` |
| `modules\*.ps1` | 22 collectors including `Browsers` and `MemoryCapture`, plus `_Common`, `_Report`, `_Timeline` |
| `build\Build-RTRScript.ps1` | Builds the single-file RTR script (`-OutFile` optional) |
| `rtr\Invoke-WinForensics-RTR.ps1` | Generated single-file script for Falcon upload |
| `tools\README.txt` | Where to put WinPmem, DumpIt, Magnet, procdump and sqlite3 (not bundled) |
| `docs\RTR.md` | Falcon RTR guide |
| `docs\KB-WinForensics.md` / `.html` / `.pdf` | This knowledge base |
| `macOS\list-scheduled-tasks.sh` | Optional macOS scheduled-task inventory (see Appendix C) |
| `README.md` | Short usage reference |

---

*WinForensics KB · v1.5.0 · Dec 1, 2026 · SOC/IR*
