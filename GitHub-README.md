# WinForensics and MacForensics

[![Status](https://img.shields.io/badge/status-beta-yellow)](#known-limitations-and-status)
[![PowerShell](https://img.shields.io/badge/PowerShell-5.1%20%2F%207-5391FE)](#requirements)
[![Bash](https://img.shields.io/badge/Bash-3.2-4EAA25)](#requirements)
[![Windows 11](https://img.shields.io/badge/Windows-11-0078D6)](#requirements)
[![macOS](https://img.shields.io/badge/macOS-13%20%7C%2014%20%7C%2015-000000)](#requirements)
[![License](https://img.shields.io/badge/license-TODO-lightgrey)](#license)

**WinForensics** (1.5.0) and **MacForensics** (1.0.0) are a pair of **read-only live triage** collectors for a single endpoint. They gather volatile state, persistence, logs, browser metadata and an optional timeline, then write a self-contained HTML report with heuristic findings, CSV/JSON datasets and a SHA256 manifest. The Windows collector targets **Windows 11** (Windows PowerShell 5.1 and PowerShell 7+) and the macOS collector targets **macOS 13 Ventura, 14 Sonoma and 15 Sequoia** on Apple Silicon and Intel (stock `/bin/bash` 3.2). Both are designed to run from a USB stick or through **CrowdStrike Falcon Real Time Response (RTR)**.

> **Status: beta, lab validation pending.** Scripts are syntax-checked and have passed small offline / synthetic tests only. They have **not yet been validated on a real Windows 11 host, a real Mac, or in a Falcon tenant.** Pilot them in a lab before an incident.

## Table of contents

- [Key features](#key-features)
- [What it collects](#what-it-collects)
- [Repository layout](#repository-layout)
- [Requirements](#requirements)
- [Quick start](#quick-start)
- [Common usage examples](#common-usage-examples)
- [Output structure](#output-structure)
- [Report and findings](#report-and-findings)
- [Privacy and safety](#privacy-and-safety)
- [Memory capture](#memory-capture)
- [Known limitations and status](#known-limitations-and-status)
- [Roadmap](#roadmap)
- [Documentation](#documentation)
- [Contributing](#contributing)
- [Disclaimer](#disclaimer)
- [License](#license)
- [Author](#author)

## Key features

- **Read-only collectors.** The tools inventory and copy artifacts; they do not disable security products, kill processes to unlock files, or change persistence. One failing collector never stops the run.
- **USB-first workflow.** Copy the folder to a stick, run it, and find a timestamped case folder next to the script, with a progress bar while collectors run.
- **Self-contained report.** `report.html` plus one CSV/JSON pair per dataset, `SuspiciousFindings.csv`, a SHA256 manifest, and an optional results archive.
- **Heuristic findings.** High, Medium and Low leads in the report and in CSV. They are starting points, not verdicts.
- **Optional merged timeline.** Event logs / unified logs, persistence, recent files, installs, browser visits and more, merged into `timeline.csv` (report view capped at 5,000 rows).
- **Browser metadata without secrets.** Parsed output never includes cookie values, passwords, payment cards or session tokens.
- **Staged, resumable runs** (`Stage1` / `Stage2` / `Stage3`, plus a Memory step) so a collection can fit CrowdStrike Falcon RTR timeouts.
- **Single-file RTR builds** (`WinForensics/build/Build-RTRScript.ps1`, `MacForensics/build/build-rtr.sh`) with compact stdout and an automatic results zip.
- **No third-party binaries bundled.** Optional tools (WinPmem, DumpIt, Magnet RAM Capture, procdump, `sqlite3.exe`, osxpmem) stay in `tools/` after you add them.

## What it collects

21 Windows collectors plus optional MemoryCapture, and 19 macOS collectors (MemoryCapture included). The table is the mapping between the two tools; details live in each operator guide.

| Area | Windows (WinForensics 1.5.0) | macOS (MacForensics 1.0.0) | Notes |
|---|---|---|---|
| System / security | SystemInfo, Defender, BitLocker, Firewall | SystemInfo, Firewall | SIP, Gatekeeper, FileVault, Secure Boot and XProtect on Mac; TPM, Secure Boot, Defender and BitLocker on Windows |
| Users / accounts | Users, Shares | Users, Sharing | Mac also covers SecureToken, hidden users, sudoers and SSH keys; remote-access services sit under Sharing |
| Persistence | RegistryPersistence, Services, ScheduledTasks, StartupFolders, WMIPersistence | Persistence | launchd (agents, daemons, SMAppService), BTM, cron, at, periodic, hooks, auth plugins, shell init files |
| Drivers / extensions | Drivers | Extensions | kexts and system extensions on Mac |
| Applications | Applications | Applications | Mac adds notarization (`spctl`), quarantine xattrs and pkg receipts |
| Processes / network | Processes, Network | Processes, Network | |
| Device history | USBHistory | Devices + UnifiedLogs (`usb`, `mounts`) | macOS has no USBSTOR-style registry; history is retention-limited |
| Logs / artifacts | EventLogs, Prefetch, RecentFiles, PSHistory | UnifiedLogs, InstallHistory, Quarantine, ShellHistory, RecentFiles | Prefetch is listed, not parsed, on Windows |
| macOS-only | — | Profiles, TCC, Quarantine | MDM/configuration profiles and privacy grants |
| Browsers | Chromium family, Firefox, Internet Explorer, legacy Edge | Safari, Chrome, Edge, Brave, Vivaldi, Opera/GX, Arc, Chromium, Firefox | IE / legacy Edge do not exist on macOS. IE `WebCacheV01.dat` is raw-copied, not parsed on-host |
| Memory | MemoryCapture (`-CaptureMemory`), optional `-ProcessDumps` (procdump only) | MemoryCapture (`--capture-memory`) | Full RAM capture is not possible on Apple Silicon; no process-dump equivalent on a stock Mac |

**Stage grouping (both tools):**

| Stage | Windows | macOS |
|---|---|---|
| Memory | Optional RAM image / process dumps (not a `-Modules` name; use `-CaptureMemory` or `-Stage Memory`) | MemoryCapture (volatile state; optional Intel image) |
| Stage1 (volatile) | SystemInfo, Processes, Network, Users, Shares, Defender, Firewall, BitLocker | Processes, Network, Users, SystemInfo |
| Stage2 (persistence / config) | RegistryPersistence, Services, ScheduledTasks, StartupFolders, WMIPersistence, Drivers, Applications, USBHistory | Persistence, Extensions, Profiles, TCC, Applications, Firewall, Sharing, Devices |
| Stage3 (logs / artifacts) | EventLogs, Prefetch, RecentFiles, PSHistory, Browsers + timeline | UnifiedLogs, InstallHistory, Quarantine, ShellHistory, RecentFiles, Browsers + timeline |

`-Modules` / `--modules` **overrides** `-Stage` / `--stage`. On Windows, Stage2/Stage3 automatically reuse a case folder for the same host from the last 12 hours; `-Resume` forces that. On Mac you must always pass `--resume`.

## Repository layout

Suggested layout when you publish this toolkit as a GitHub repository:

```
.
├── README.md                          # this file
├── LICENSE                            # TODO: add a license (MIT suggested)
├── .gitignore
├── docs/                              # optional repo-level index; operator guides live under each tool
├── WinForensics/                      # v1.5.0 — Windows 11
│   ├── Invoke-WinForensics.ps1
│   ├── Run-Forensics.bat              # self-elevating launcher
│   ├── README.md
│   ├── docs/
│   │   ├── KB-WinForensics.md         # full operator guide (also .html / .pdf)
│   │   └── RTR.md
│   ├── modules/                       # collectors + shared helpers
│   ├── build/Build-RTRScript.ps1
│   ├── rtr/Invoke-WinForensics-RTR.ps1
│   ├── tools/README.txt               # optional binaries go here; nothing is bundled
│   └── macOS/                         # small scheduled-task helper; not a substitute for MacForensics
└── MacForensics/                      # v1.0.0 — macOS 13–15
    ├── run-macforensics.sh
    ├── README.md
    ├── docs/
    │   ├── KB-MacForensics.md
    │   └── RTR.md
    ├── lib/                           # shared helpers and HTML report
    ├── modules/
    ├── build/build-rtr.sh
    ├── rtr/macforensics-rtr.sh
    ├── tools/README.txt
    └── tests/                         # synthetic-data smoke test for non-Mac boxes
```

## Requirements

### Windows (WinForensics)

| Requirement | Details |
|---|---|
| **Administrator or SYSTEM** | Needed for full results. Without admin the tool warns and continues, but the Security event log, BitLocker, Secure Boot, memory capture, other users' hive data and some process details will be missing. `Run-Forensics.bat` requests elevation on its own. |
| **PowerShell** | Windows PowerShell 5.1 (built into Windows 11) or PowerShell 7+. The `.bat` uses `pwsh` if installed, otherwise `powershell`. Falcon RTR always uses 5.1. |
| **USB stick** | **exFAT or NTFS**. FAT32 cannot hold a memory image over 4 GB. Size the stick for RAM plus about 10 percent if you plan to capture memory. |
| **Optional tools** (not bundled) | WinPmem, DumpIt or Magnet RAM Capture for `-CaptureMemory`; Sysinternals procdump for `-ProcessDumps`; official `sqlite3.exe` (or PSSQLite / `System.Data.SQLite.dll`) to parse browser databases on-host. See [WinForensics/tools/README.txt](WinForensics/tools/README.txt). |

### macOS (MacForensics)

| Requirement | Details |
|---|---|
| **sudo (root)** | Needed for full results. Without root the tool warns and continues, but other users' data, BTM/login items, pf, profiles, cron tabs, system logs and TCC will be missing. |
| **Full Disk Access (TCC)** | Root alone cannot read TCC-protected data. Grant FDA to Terminal (or iTerm) for USB use, or rely on the Falcon sensor in RTR, then quit and reopen the app. Without FDA, Safari, TCC.db, KnowledgeC and similar sources are gaps listed in `PermissionErrors.csv`, and `~/Downloads` / `~/Desktop` are skipped on purpose so no consent prompt appears on the suspect's screen. |
| **bash** | Stock `/bin/bash` 3.2 is enough. No Homebrew, Xcode or Command Line Tools are required. `python3` is optional and only used if a real interpreter exists — the `/usr/bin/python3` stub is never started without the Command Line Tools, because it would show an install dialog. |
| **USB stick** | **exFAT** (cross-platform) or APFS. |
| **Optional memory tool** (Intel only, not bundled) | `tools/osxpmem.app/osxpmem`, `tools/osxpmem` or `tools/memcapture`. See [MacForensics/tools/README.txt](MacForensics/tools/README.txt). |

## Quick start

### Windows

1. Copy the `WinForensics` folder to an **exFAT or NTFS** USB stick.
2. Optional: place approved tools in `WinForensics\tools\` (nothing is bundled).
3. If the folder came from a download, unblock it on the **analysis** machine first:

```powershell
# Inside the WinForensics folder, on the analysis machine.
Get-ChildItem -Recurse | Unblock-File
```

4. On the target, double-click `Run-Forensics.bat` and accept the UAC prompt, or run from an already elevated prompt:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\Invoke-WinForensics.ps1
```

5. Open `Output\<HOST>_<timestamp>\report.html` on your analysis machine. `-ExecutionPolicy Bypass` applies only to that process.

### macOS

1. Copy the `MacForensics` folder to an **exFAT or APFS** USB stick. If the toolkit was downloaded, you can clear quarantine on the analysis Mac first: `xattr -dr com.apple.quarantine MacForensics`.
2. On the target, grant **Full Disk Access** to Terminal (System Settings → Privacy & Security → Full Disk Access) if policy allows, then quit and reopen Terminal:

```bash
cd /Volumes/<USB>/MacForensics
sudo ./run-macforensics.sh
# If the execute bit was dropped:
sudo bash run-macforensics.sh
```

3. Open `Output/<HOST>_<timestamp>/report.html` on your analysis machine. Revoke Terminal's Full Disk Access afterwards if policy requires it.

## Common usage examples

Every flag below exists in the current scripts. The full option tables are in each tool's README and in section 5 of the operator guides.

### Quick triage

```powershell
# Windows: no hashing/signatures, 1 day of events, smaller browser cap.
Run-Forensics.bat -Quick
```

```bash
# macOS: no codesign/hash/spctl, 1 day of logs, smaller caps.
sudo ./run-macforensics.sh --quick --skip-logs
```

### Narrow the collectors

```powershell
.\Invoke-WinForensics.ps1 -Quick -Modules SystemInfo,Processes,Network,ScheduledTasks,RegistryPersistence
```

```bash
sudo ./run-macforensics.sh --modules Processes,Network,Persistence,TCC
```

### Memory and timeline

```powershell
# tools\ must contain WinPmem (or DumpIt / Magnet RAM Capture); stick large enough for RAM + 10%.
Run-Forensics.bat -CaptureMemory -Timeline -LoadUserHives
```

```bash
# Intel memory attempt (usually fails with SIP on macOS 11+; Apple Silicon records NotPossible).
sudo ./run-macforensics.sh --capture-memory --timeline
```

### Browsers, last N days

```powershell
# Last 7 days, keep hashed raw DBs (sensitive). -LoadUserHives also reads logged-off users.
.\Invoke-WinForensics.ps1 -Modules Browsers -BrowserDays 7 -BrowserRawCopy -LoadUserHives
```

```bash
sudo ./run-macforensics.sh --modules Browsers --browser-days 7 --browser-raw-copy
```

Inventory, extensions and settings only (no history, cookies, logins or WebCache copy):

```powershell
.\Invoke-WinForensics.ps1 -SkipBrowserHistory
```

```bash
sudo ./run-macforensics.sh --skip-browser-history
```

### CrowdStrike Falcon RTR (unverified)

Build the single-file script once, upload it as a custom script, then stage the collection. This path has **not been tested in a Falcon tenant**. Confirm timeouts, the `get` size limit and your role permissions in your console first. Official `runscript` wait range is 1–600 s; the examples use 540 so you still receive output.

**Windows** — from an analysis machine, then in RTR:

```powershell
powershell -ExecutionPolicy Bypass -File .\build\Build-RTRScript.ps1
# -> rtr\Invoke-WinForensics-RTR.ps1
```

```
# Optional tools (memory and on-host browser parsing).
mkdir C:\Windows\Temp\WinForensics
mkdir C:\Windows\Temp\WinForensics\tools
cd C:\Windows\Temp\WinForensics\tools
put winpmem_mini_x64_rc2.exe
put sqlite3.exe
```

```
runscript -CloudFile="WinForensics" -CommandLine="-Stage Stage1" -Timeout=540
runscript -CloudFile="WinForensics" -CommandLine="-Stage Stage2 -LoadUserHives" -Timeout=540
runscript -CloudFile="WinForensics" -CommandLine="-Stage Stage3 -LoadUserHives" -Timeout=540
get "C:\Windows\Temp\WinForensics\<HOST>_<ts>.zip"
runscript -CloudFile="WinForensics" -CommandLine="-Cleanup" -Timeout=120
```

If a stage times out: `-Resume`, or `-Resume -Modules Browsers`. Memory images are **not** inside the zip; retrieve `memory\` separately. `-Cleanup` only deletes a path that ends in `\WinForensics` and refuses the default USB output folder.

**macOS:**

```bash
./build/build-rtr.sh
# -> rtr/macforensics-rtr.sh
```

```
runscript -CloudFile="MacForensics" -CommandLine="--stage Stage1" -Timeout=540
runscript -CloudFile="MacForensics" -CommandLine="--stage Stage2 --resume" -Timeout=540
runscript -CloudFile="MacForensics" -CommandLine="--stage Stage3 --resume" -Timeout=540
get /tmp/MacForensics/<HOST>_<ts>.zip
runscript -CloudFile="MacForensics" -CommandLine="--cleanup" -Timeout=60
```

Always pass `--resume` from Stage2 onwards (no 12-hour auto-reuse). `--cleanup` deletes `/tmp/MacForensics` only (it refuses symlinks and any other path). The Falcon sensor normally has Full Disk Access.

Detached mode (`-Detach` / `--detach`) starts a background run and returns immediately so you can poll `status.txt`. Whether the child process outlives the `runscript` session is **unverified** on real sensors. Prefer staged collection if `status.txt` stays `RUNNING` and the log stops growing.

## Output structure

```
<HOST>_<timestamp>/
  report.html              dashboard, findings, collapsible sections, optional timeline/browsers
  data/*.csv / *.json      one pair per dataset; SuspiciousFindings.csv
                           (Mac also writes PermissionErrors.csv)
  collector_status.csv     status and duration per collector
  collection.log  summary.txt  status.txt  manifest_sha256.txt
  timeline.csv             with -Timeline / --timeline, or Stage3
  state/                   resume state (not archived)
  browsers/raw/            raw DB copies (sensitive)
  memory/                  RAM image when captured (not zipped on Windows)
  raw/<Module>/            Mac: raw command output
  shellhistory/<user>/     Mac: hashed copies of history files
<HOST>_<timestamp>.zip     (RTR by default; Windows also with -Zip; Mac also .tar.gz)
```

Defaults:

| | Interactive / USB | RTR mode |
|---|---|---|
| Windows output | `<script>\Output\<HOST>_<ts>` | `C:\Windows\Temp\WinForensics\<HOST>_<ts>` |
| macOS output | `<script>/Output/<HOST>_<ts>` | `/tmp/MacForensics/<HOST>_<ts>` |

RTR mode is auto-detected (Windows: SYSTEM `S-1-5-18` and non-interactive; macOS: root, no TTY, no `SUDO_USER`). You can also pass `-RTR` / `--rtr` explicitly.

Verify the manifest after every transfer, then open the report on an analysis machine. Findings are heuristics — confirm them against the raw CSV. Live triage leaves traces (the script process, prefetch or shell history, event or unified-log entries, a USB mount). Document the time you ran it. This is not a replacement for a forensic disk image.

## Report and findings

Open `report.html` on the analysis machine. You get:

1. A header (host, user, elevation / Full Disk Access, generation time). Incomplete runs are called out.
2. Summary cards per collector (row count, status, seconds).
3. On Mac, a **Permission errors** section — read it before trusting an empty Safari, TCC or KnowledgeC section.
4. **Suspicious findings**, with High / Medium / Low counters and a filterable table.
5. An optional **Timeline** (source dropdown and search; 5,000-row display cap).
6. An optional **Browsers** section, with a privacy note at the top.
7. Collapsible collector details. HTML tables cap at **500 rows**; the CSVs are complete.

Severities are **heuristic leads, not verdicts**:

| Severity | Meaning | Typical examples | Analyst action |
|---|---|---|---|
| **High** | Strong persistence or attack indicator | IFEO debugger, WMI consumer, unusual Winlogon / AppInit, unsigned running driver, event log cleared, SIP or Gatekeeper off, deleted binary still running, `DYLD_INSERT_LIBRARIES`, off-store browser extension with risky permissions, executable downloaded over HTTP or from a bare IP | Triage now; consider containment |
| **Medium** | Suspicious or weakening configuration | Defender exclusions or tamper protection off, unquoted service paths, FileVault off, hidden users, NOPASSWD sudo, remote sharing, browser proxy, unsigned IE BHOs, TypedURL or history to a bare IP | Investigate in context |
| **Low** | Informational or hygiene | Recent installs, extra local admins, unsigned user apps, an external volume (including your USB stick) | Review if related to the incident |

Expect false positives on developer machines, MDM estates and hosts that run legitimate remote-support tools. Start with `collector_status.csv` and `collection.log` so you know what is missing, then work High findings first.

## Privacy and safety

- **Read-only by design.** Collectors wrap work in error handling (Windows: try/catch; macOS: a subshell with a 1500 s limit). The tools do not uninstall software, stop services, or disable Defender / SIP / Gatekeeper.
- **No secrets in parsed output.** Cookie values, passwords, payment cards and session tokens are never written to the HTML report or the parsed CSVs. Cookie and login **metadata** (host, path, timestamps, flags) may be.
- **Raw database copies are sensitive.** With `-BrowserRawCopy` / `--browser-raw-copy`, or when Windows has no SQLite helper, copies under `browsers/raw/` can contain secrets (and IE `WebCacheV01.dat` can hold cached pages and URLs with login tokens). Treat that folder as evidence. It is called out in the report and in `Browsers_Status.csv`.
- **No `comsvcs` / `rundll32` MiniDump.** `-ProcessDumps` uses Sysinternals procdump only, and only if it is present in `tools\`. Dumping `lsass` will likely alert EDR; coordinate first.
- **Processes are never killed** to unlock a browser database or `WebCacheV01.dat`. If a file is locked, the collector notes it and continues. On Windows, a Volume Shadow Copy / `esentutl` backup copy is used when running as admin.
- **Cleanup is path-constrained.** Windows `-Cleanup` only deletes a work folder whose path ends in `\WinForensics` and refuses the default USB `Output` path. macOS `--cleanup` deletes `/tmp/MacForensics` (or `/private/tmp/MacForensics`) only, and refuses symlinks.
- **`-LoadUserHives`** (Windows) loads a *copy* of logged-off users' `NTUSER.DAT` and unloads it afterwards.

## Memory capture

PowerShell and Bash cannot read physical RAM themselves. Nothing is bundled; you add an approved tool and the collector records its path, version and SHA256.

**Windows** (`-CaptureMemory`):

- Preferred: [WinPmem](https://github.com/Velocidex/WinPmem/releases) in `tools\` (for example `winpmem_mini_x64_rc2.exe` or `go-winpmem_amd64_*.exe`). `DumpIt.exe` and `MagnetRAMCapture.exe` are also detected; Magnet support is best-effort.
- Requires Administrator. Checks free space ≥ 1.1 × RAM. Writes `<case>\memory\<HOST>_mem.raw` (DumpIt uses `.dmp`) and SHA256 in `data/MemoryCapture_Acquisition.csv`.
- The image is in the manifest but **not** in the results zip. The reported ~4 GB RTR `get` cap is from third-party sources only and has not been verified against official CrowdStrike documentation.
- External tool command lines follow published usage but have not been executed in this project.

**macOS** (`--capture-memory`):

- **Apple Silicon:** live full RAM acquisition is not possible with public tools. Status is recorded as `NotPossible`. Volatile state (vm_stat, swap, top, open files, boot-args) and the Processes / Network collectors still run.
- **Intel:** the first of `tools/osxpmem.app/osxpmem`, `tools/osxpmem`, `tools/memcapture` is invoked as `<tool> -o <case>/memory/<host>_mem.aff4`, after a 1.1 × RAM free-space check. osxpmem generally fails on macOS 11+ with SIP enabled. There are no process dumps.

## Known limitations and status

**Status: beta, lab validation pending.**

- Not yet run on a real Windows 11 endpoint, a real Mac, or through CrowdStrike Falcon RTR. Windows has passed the PowerShell parser and small offline tests; macOS has passed `bash -n` (bash 5 and bash 3.2.57), ShellCheck, and an end-to-end run on Linux against synthetic macOS data.
- `-Detach` / `--detach` after `runscript` returns is unverified on real sensors.
- **Windows:** event coverage depends on audit policy (4688, 4104). Prefetch files are listed only, not parsed. IE / legacy Edge visit history in `WebCacheV01.dat` is raw-copied only (use NirSoft BrowsingHistoryView or ESEDatabaseView offline; neither is bundled). Browser parsing needs `sqlite3.exe`, PSSQLite or System.Data.SQLite; otherwise only raw copies are stored. Resume skips any collector that already has `state\<Module>.xml`, including errors — retry with `-Resume -Modules EventLogs`.
- **macOS:** Full Disk Access is required for several sources; gaps go to `PermissionErrors.csv`. Unified logs are queried with targeted predicates and capped (they are not a full `log collect` archive). KnowledgeC is much less populated on macOS 14+ (Biome / SEGB is not parsed). `Cookies.binarycookies` is not parsed. `spctl -a` may contact Apple's servers; use `--quick` on isolated networks. There is no persistent USB history and no process-dump option.
- **Reporting caps.** HTML tables show 500 rows and the timeline 5,000; the CSVs are complete. Browser history is capped at 5,000 rows per profile (500 in quick mode) and by `-BrowserDays` / `--browser-days` (default 30).
- **Out of scope.** Full disk imaging, MFT/USN, SRUM, Amcache/Shimcache, FSEvents, Biome, keychain analysis, iCloud / Mail / Messages content, Time Machine, password or cookie decryption, and multi-host orchestration.

A first lab run will show where live parsing needs tuning. Keep the raw module output (especially `raw/` on Mac) so a missed field is not lost.

## Roadmap

Planned or useful next steps — none of these are implemented yet:

- Lab validation on real Windows 11 and macOS 13–15 hardware, and a Falcon RTR tenant (timeouts, `get` size limits, detached child lifetime, memory-tool command lines).
- Offline or on-host parsing of IE / legacy Edge `WebCacheV01.dat` (ESE), still without collecting secrets into parsed output.
- Deeper Windows Prefetch parsing (run count, referenced files).
- A supported process-dump path on macOS, if one can be done safely without bundling a driver.
- Better coverage of macOS 14+ application-usage artifacts (Biome / SEGB) as documentation and safe parsers allow.
- Optional password-protected results archives.

Issues and pull requests that tighten collectors, documentation or tests are welcome. Please keep the privacy rules above intact.

## Documentation

| Document | Contents |
|---|---|
| [WinForensics/README.md](WinForensics/README.md) | Short Windows usage, parameter table, changelog |
| [WinForensics/docs/KB-WinForensics.md](WinForensics/docs/KB-WinForensics.md) | Full operator guide (also `.html` / `.pdf`): collectors, memory, browsers, RTR, evidence handling, FAQ |
| [WinForensics/docs/RTR.md](WinForensics/docs/RTR.md) | Falcon RTR build, staging, resume, memory, cleanup |
| [MacForensics/README.md](MacForensics/README.md) | Short macOS usage, option table, changelog |
| [MacForensics/docs/KB-MacForensics.md](MacForensics/docs/KB-MacForensics.md) | Full operator guide (also `.html` / `.pdf`), including a parity appendix versus WinForensics 1.5.0 |
| [MacForensics/docs/RTR.md](MacForensics/docs/RTR.md) | Falcon RTR for the Bash collector |
| [WinForensics/tools/README.txt](WinForensics/tools/README.txt) / [MacForensics/tools/README.txt](MacForensics/tools/README.txt) | Optional tools; nothing is bundled |
| [MacForensics/tests/run-linux-test.sh](MacForensics/tests/run-linux-test.sh) | Synthetic-data smoke test on a non-Mac box |

## Contributing

- Open an issue or pull request against this repository. Describe the host OS (including Windows 11 build or macOS version and chip), the exact command line, and attach `collector_status.csv` / `collection.log` when reporting a collector miss — not raw browser databases.
- Keep **Windows PowerShell 5.1** compatibility (no ternary operator, no `??`) and **Bash 3.2** compatibility (no associative arrays in the Bash 4 sense, no `mapfile` as a hard requirement).
- Parse-check before you send a change: `[System.Management.Automation.Language.Parser]::ParseFile` for `.ps1`, `bash -n` (ideally 3.2) and ShellCheck for `.sh`.
- Do not add third-party binaries under `tools/`. Do not add parsed cookie values, passwords, payment cards or tokens to any dataset. Collectors must stay read-only.
- Ignore case folders (`Output/`, timestamped `<HOST>_20*` directories) and tool binaries so they are not committed. A template is provided as `GitHub-gitignore.txt` (rename it to `.gitignore` at the repository root).

## Disclaimer

This toolkit is for **authorized** incident response, security operations and research only. You are responsible for having legal authority to collect data from the target host, for complying with applicable law and policy (including privacy and workplace rules), and for how you store, transfer and retain evidence. The authors and contributors provide the software as-is, without warranty, and are not liable for missed detections, incomplete collections, operational impact, or misuse.

Live triage is not a substitute for a forensic image when a case may go to legal or HR proceedings. Always verify findings against the raw datasets.

## License

**TODO:** no license file is included yet. [MIT](https://opensource.org/licenses/MIT) is a reasonable default for a public toolkit like this (short, permissive, and familiar on GitHub). Add a `LICENSE` file at the repository root and replace the license badge at the top before you publish. Until then, treat the code as source-available and do not assume you have been granted rights beyond viewing it.

## Author

Author: Gabriel Z
