# KB: MacForensics – macOS Live Triage Toolkit

**Version:** MacForensics 1.0.0 · **KB date:** Dec 1, 2026 · **Audience:** SOC / Incident Response analysts

> **Status warning.** MacForensics has passed `bash -n` (bash 5 and bash 3.2.57) and ShellCheck. It was also tested end to end on Linux against synthetic macOS data, using bash 3.2.57 and Apple's own `awk` (20200816) built from Apple's open-source release. It has **not yet been run on a real Mac or through CrowdStrike Falcon RTR**. Every step that calls a macOS-only command (`plutil`, `codesign`, `spctl`, `log`, `sfltool`, `system_profiler`, `profiles`, `kmutil`, `dscl`, `pluginkit`, macOS `lsof`) is untested. Do a test run on a lab Mac before using it on a live incident. See [Appendix A: Known limitations](#appendix-a-known-limitations).

This knowledge base is the full operator guide and the macOS counterpart of WinForensics 1.5.0. For a short usage card see `README.md`. For Falcon-only detail see `docs/RTR.md`.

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
- [Appendix C: Parity with WinForensics 1.5.0](#appendix-c-parity-with-winforensics-150)
- [Appendix D: Files in the toolkit](#appendix-d-files-in-the-toolkit)

---

## 1. Overview and scope

MacForensics is a **read-only Bash live-triage collector** for **one** Mac. It is designed to run from a USB stick or through CrowdStrike Falcon Real Time Response (RTR). It targets **macOS 13 Ventura, 14 Sonoma and 15 Sequoia** on **Apple Silicon and Intel**. It runs on the stock `/bin/bash` 3.2 with only built-in tools (`sqlite3`, `plutil`, `codesign`, `spctl`, `log`, `lsof`, `system_profiler`, `sfltool`, and others). No Homebrew, Xcode or Command Line Tools are required.

It runs 19 modular collectors (`modules/*.sh`) and writes, into a timestamped case folder:

- CSV and JSON for every dataset
- a self-contained **HTML report** (dashboard, suspicious findings, permission errors, optional timeline, browsers, collapsible collector sections)
- a **SHA256 manifest** of output files, and a `.zip` or `.tar.gz` archive with its own hash

**In scope:** live triage of a single Mac — volatile state, persistence (launchd, BTM, cron, hooks), configuration (profiles, TCC, firewall, sharing), logs and artifacts, browser metadata, an optional timeline, and heuristic findings.

**Out of scope:** disk imaging, FSEvents, Biome / SEGB, a full Unified Log archive export (`log collect`), keychain analysis, iCloud / Mail / Messages content, Time Machine, and process memory dumps. Full physical RAM capture is **not possible** on Apple Silicon; on Intel it depends on a user-supplied tool that usually fails with SIP on macOS 11+. See [section 7](#7-memory-capture).

Findings are **heuristic leads, not verdicts**. Verify each one against the raw CSV. Gaps caused by missing Full Disk Access are listed in `PermissionErrors.csv` — read that section before trusting an empty collector.

---

## 2. Requirements and preparation

### 2.1 Requirements

| Requirement | Details |
|---|---|
| **sudo (root)** | Needed for full results. Without root the tool warns and continues with less data: no other users' data, BTM / login items, pf rules, profiles, cron tabs, sudoers, or root shell history. |
| **Full Disk Access (TCC)** | Root alone **cannot** read TCC-protected data. The *responsible app* needs FDA: Terminal or iTerm for USB use, the Falcon sensor for RTR. Without it you lose Safari, TCC.db, KnowledgeC and the Trash, and `~/Downloads` and `~/Desktop` are skipped on purpose (touching them would pop a consent prompt on the user's screen). Grant it in **System Settings → Privacy & Security → Full Disk Access**, then quit and reopen Terminal. Remove it afterwards if policy requires. |
| **bash** | The stock `/bin/bash` 3.2 is enough. No Homebrew, Xcode or Command Line Tools needed. |
| **python3** (optional) | Used only if a real interpreter exists (Homebrew, or `/usr/bin/python3` with Command Line Tools installed). The `/usr/bin/python3` stub is **never** started otherwise, because it would show an installer dialog. Without python, `awk` does the JSON conversion. |
| **USB stick** | **exFAT** (works with Mac and Windows) or APFS. Leave room for the case folder (usually 5–200 MB; more with `--browser-raw-copy`; RAM size for an Intel memory image). |
| **Memory tool** (optional, Intel only, not bundled) | `tools/osxpmem.app/osxpmem`, `tools/osxpmem` or your own `tools/memcapture`. See [section 7](#7-memory-capture). |

Follow your organization's approval before putting any third-party binary in `tools/`, and record its SHA256 (MacForensics logs the hash of any tool it runs).

### 2.2 USB layout

```
MacForensics/
  run-macforensics.sh     main launcher (keep the execute bit if the stick allows it)
  lib/                    common.sh, report.sh
  modules/                19 collectors
  tools/                  optional binaries (see tools/README.txt) — nothing is bundled
  rtr/                    pre-built single-file script for Falcon
  build/                  build-rtr.sh, build-kb.py
  docs/                   this KB, RTR.md
  tests/                  synthetic-data smoke test for non-Mac boxes
  Output/                 created at runtime
```

exFAT may drop the execute bit. If `./run-macforensics.sh` is not executable, use `sudo bash run-macforensics.sh`.

If the toolkit was downloaded, you can clear quarantine on the analysis Mac before copying it to the stick:

```bash
# On the analysis Mac, not on the suspect host.
xattr -dr com.apple.quarantine MacForensics
```

Shell scripts run through `bash` are not blocked by Gatekeeper, but clearing quarantine avoids surprises.

### 2.3 Full Disk Access

1. Open **System Settings → Privacy & Security → Full Disk Access**.
2. Enable Terminal (or iTerm, if that is what you will use).
3. **Quit and reopen** the terminal. FDA granted in an already-open session does not apply until restart.
4. Confirm at start-up: the log line and the report header show `Full Disk Access: yes/no`. The probe reads 1 byte of `/Library/Application Support/com.apple.TCC/TCC.db` and writes nothing.
5. After the case is closed, revoke Terminal's FDA if policy requires, and note the times in the case log.

Under RTR, the Falcon sensor normally already has FDA. If the report says `no`, check the sensor's privacy profile.

### 2.4 Preparation checklist

1. Open a case and get approval for live response, FDA, and (if relevant) an Intel memory tool.
2. Copy the toolkit to an exFAT or APFS stick.
3. Decide the mode: interactive USB, `--quick` triage, staged RTR, or a custom `--modules` set.
4. Plan where evidence will land (`Output/` on the stick, or `--output` on a writable volume).

---

## 3. Quick start

1. Copy the whole `MacForensics` folder to the USB stick.
2. On the target Mac, grant Terminal Full Disk Access if policy allows ([section 2.3](#23-full-disk-access)), then open Terminal.
3. Run the commands below. If the stick dropped the execute bit, use `sudo bash run-macforensics.sh`.

```bash
# Default full collection. Output goes to ./Output/<HOST>_<yyyymmdd_HHMMSS>/.
cd /Volumes/<USB>/MacForensics
sudo ./run-macforensics.sh
```

Watch the progress bar. At the end a summary shows the findings count, collector status, the case folder and the archive hash. Open `Output/<HOST>_<yyyymmdd_HHMMSS>/report.html` on your **analysis machine** (not on the suspect Mac if you can avoid it).

```bash
# Quick first look: no codesign/hash/spctl, 1 day of logs, smaller browser cap.
sudo ./run-macforensics.sh --quick --skip-logs
```

```bash
# Show every option (also accepted as --help).
./run-macforensics.sh --help
```

---

## 4. Running modes

| Mode | How it starts | Output root | Notes |
|---|---|---|---|
| Interactive / USB | `sudo ./run-macforensics.sh` | `<script>/Output/<HOST>_<ts>` | Progress bar. An archive is created by default. |
| Root | `sudo` | Same | Required for a complete collection. Without root the tool warns and continues. |
| Quick | `--quick` | Same | No codesign, SHA256 or `spctl`; logs 1 day / 200 lines per query (default 7 / 2000); browser and quarantine cap 500 rows (default 5000); staging dirs and KnowledgeC 7 days; no Spotlight query; at most 300 pkg receipts. |
| Staged | `--stage Memory`, `Stage1`, `Stage2` or `Stage3` | Same, or `/tmp/MacForensics` in RTR | Splits work to fit a timeout. `Stage3` also turns the timeline on. |
| Resume | `--resume` or `--resume-folder DIR` | Reuses the case folder | Skips collectors already finished **without** `Error`. Failed collectors run again. Rebuilds the report, manifest and archive from all stages. Unlike WinForensics, Stage2/Stage3 do **not** auto-resume — you must pass `--resume`. |
| Detach | `--detach` | RTR base `/tmp/MacForensics` | Relaunches with `nohup` in RTR mode and returns at once. Poll `status.txt`. Whether the sensor lets the child outlive `runscript` is **unverified**. |
| RTR | `--rtr`, or auto when root, no TTY, and no `SUDO_USER` | `/tmp/MacForensics/<HOST>_<ts>` | No progress bar. Archive plus `.sha256`. Compact stdout summary. `--no-rtr` forces interactive behaviour. |

**Stage map**

| Stage | Collectors |
|---|---|
| `Memory` | MemoryCapture only (volatile state; optional Intel RAM image with `--capture-memory`) |
| `Stage1` (volatile) | Processes, Network, Users, SystemInfo |
| `Stage2` (persistence and config) | Persistence, Extensions, Profiles, TCC, Applications, Firewall, Sharing, Devices |
| `Stage3` (logs and artifacts) | UnifiedLogs, InstallHistory, Quarantine, ShellHistory, RecentFiles, Browsers, and the timeline |
| `All` (default) | MemoryCapture + Stage1 + Stage2 + Stage3. Add `--capture-memory` if you also want an Intel RAM image. |

**Important behaviours**

- **`--modules` overrides `--stage`.** Unknown names cause the script to exit with an error and a list of valid collectors. MemoryCapture can be named in `--modules`.
- **`Stage3` turns the timeline on** even if `--modules` narrows the collector list.
- **Resume skip rule:** a collector is skipped only if its status file exists and does **not** contain `"Error"`. This differs from WinForensics, which skips any collector that already has state, including failures.
- **`--cleanup` deletes only `/tmp/MacForensics`** (or `/private/tmp/MacForensics`) and refuses symlinks or any other path. It will not delete a USB `Output/` folder.
- **If `/tmp/MacForensics` already exists as a symlink or is owned by another user, the run refuses to start.** Inspect or remove it, or use `--output`.
- Each collector runs in a subshell with a timeout (1500 s by default; MemoryCapture with `--capture-memory` gets 11000 s). One failing collector never stops the run.
- Windows-style spellings are accepted (`-Quick`, `-Stage Stage1`, `-BrowserDays=7`, `-SkipEventLogs`, `-OutputPath`, `-ToolsPath`, `-NoZip`), so WinForensics runbooks carry over.

---

## 5. Parameter reference

These are all of the options parsed by `run-macforensics.sh` (v1.0.0). Long GNU-style flags are the documented form. Values can be a separate argument or `--flag=value`. `--help` / `-h` and `--version` also exist.

| Option | Default | Description | Example |
|---|---|---|---|
| `--output DIR` | `<script>/Output` (RTR: `/tmp/MacForensics`) | Base folder. A `<HOST>_<timestamp>` case folder is created inside it. Also accepted as `--output-path`. | `--output /Volumes/EVIDENCE/IR-042` |
| `--modules A,B` | all collectors for the chosen `--stage` | Run only these collectors (comma-separated, case-insensitive). **Overrides `--stage`.** | `--modules Processes,Network,Persistence` |
| `--stage S` | `All` | `All`, `Memory`, `Stage1`, `Stage2` or `Stage3`. `Stage3` also turns on the timeline. | `--stage Stage1` |
| `--resume` | off | Reuse the newest case folder for this host; skip collectors already finished (failed ones run again). | `--resume` |
| `--resume-folder DIR` | (none) | Same as `--resume`, for a given case folder. | `--resume-folder /tmp/MacForensics/mac01_20261201_140000` |
| `--quick` | off | No codesign / SHA256 / `spctl`; shorter logs and smaller caps (see [section 4](#4-running-modes)). | `--quick` |
| `--timeline` | off (on with `Stage3`) | Build `timeline.csv` and the Timeline section. | `--timeline` |
| `--skip-logs` | off | Leave out UnifiedLogs. Also accepted as `--skip-event-logs`. | `--skip-logs` |
| `--log-days N` | 7 (quick: 1) | Unified log look-back in days. | `--log-days 2` |
| `--no-browser-data` | off | Leave out Browsers. | `--no-browser-data` |
| `--skip-browser-history` | off | Browsers: inventory, extensions and settings only (no history, downloads, searches, cookie or login metadata). | `--skip-browser-history` |
| `--browser-days N` | 30 | History / downloads / searches look-back. Also used for staging dirs, Spotlight and KnowledgeC. | `--browser-days 7` |
| `--browser-raw-copy` | off | Keep hashed raw copies of browser databases in `browsers/raw/` (**sensitive**). | `--browser-raw-copy` |
| `--capture-memory` | off | Try full RAM capture with a tool from `tools/` (Intel only). | `--capture-memory` |
| `--tools DIR` | `<script>/tools` (RTR: `/tmp/MacForensics/tools`) | Tools folder. Also accepted as `--tools-path`. | `--tools /usr/local/ir-tools` |
| `--rtr` / `--no-rtr` | auto | Force or disable RTR mode. Auto when root, no TTY, and no `SUDO_USER`. | `--rtr` |
| `--no-archive` | off | Do not create the `.zip` or `.tar.gz`. Also accepted as `--no-zip`. | `--no-archive` |
| `--archive-format F` | `zip` | `zip` (via `/usr/bin/zip`, else `ditto`) or `tar` (`.tar.gz`). Falls back to tar.gz if zip is unavailable. `state/` is left out of the archive except with the `ditto` fallback. `--zip` / `--archive` turn archiving back on. | `--archive-format tar` |
| `--detach` | off | Background run in RTR mode; poll `status.txt`. | `--detach` |
| `--cleanup` | off | Delete `/tmp/MacForensics` (exact path only) and exit. | `--cleanup` |

Valid `--modules` names: `MemoryCapture`, `Processes`, `Network`, `Users`, `SystemInfo`, `Persistence`, `Extensions`, `Profiles`, `TCC`, `Applications`, `Firewall`, `Sharing`, `Devices`, `UnifiedLogs`, `InstallHistory`, `Quarantine`, `ShellHistory`, `RecentFiles`, `Browsers`.

### 5.1 Command examples

```bash
# Quick triage of high-value collectors only.
sudo ./run-macforensics.sh --quick --modules Processes,Network,Persistence,TCC
```

```bash
# Full collection with timeline, written to a dedicated evidence volume.
sudo ./run-macforensics.sh --timeline --output /Volumes/EVIDENCE/IR-2026-042
```

```bash
# Browsers only, last 7 days, keep hashed raw database copies (sensitive).
sudo ./run-macforensics.sh --modules Browsers --browser-days 7 --browser-raw-copy
```

```bash
# Skip unified logs on a first pass (they are the slowest collector).
sudo ./run-macforensics.sh --timeline --skip-logs
```

```bash
# Intel memory attempt plus a full collection (usually fails with SIP — see section 7).
sudo ./run-macforensics.sh --capture-memory --timeline
```

```bash
# Produce a tar.gz archive instead of zip, or skip the archive entirely.
sudo ./run-macforensics.sh --timeline --archive-format tar
sudo ./run-macforensics.sh --timeline --no-archive
```

---

## 6. Collectors

Each collector lives in `modules/<Name>.sh` as `collect_<Name>`, writes `data/<Name>_<Dataset>.csv` and `.json`, and records permission problems in `data/PermissionErrors.csv`. Raw command output is kept under `raw/<Module>/`. One failing or partial collector never stops the run.

### 6.1 MemoryCapture

See [section 7](#7-memory-capture). Always in `All`; alone in `--stage Memory`. Switch: `--capture-memory`, `--tools`.

### 6.2 Processes

**What it collects.** PID, PPID, user, start time (UTC), path, command line, code signature and SHA256.

**Output files.** `data/Processes_Processes.csv`.

**Key fields.** PID, PPID, UID, User, Started_UTC, Path, Signing, Authority, TeamID, SHA256, CommandLine.

**Heuristics.** Deleted binary still running; unsigned, `/tmp` or hidden paths; reverse-shell or download-and-execute command lines; Office or browser spawning shells.

**Related switches.** Stage1 / All. `--quick` skips codesign and hash checks.

### 6.3 Network

**What it collects.** Sockets with process and path, listeners, interfaces, routes, ARP, DNS, `/etc/hosts`, system proxies, and known Wi-Fi networks.

**Output files.** `data/Network_Connections.csv`, `Network_Interfaces.csv`, `Network_ARP.csv`, `Network_DNSServers.csv`, `Network_Hosts.csv`, `Network_Proxy.csv`, `Network_WifiKnownNetworks.csv`. Routes and listeners are also reflected in connections / raw output.

**Key fields.** Proto, Local, Remote, State, PID, Process, User, Path; Interface, IPv4, IPv6, MAC; SSID and join timestamps for known Wi-Fi.

**Heuristics.** Interpreters with outbound connections; C2-style ports; custom hosts entries; proxy or PAC.

**Related switches.** Stage1 / All.

### 6.4 Users

**What it collects.** Local accounts (admin, hidden, SecureToken, created / password-set / failed-login times), groups, `who` / `last`, loginwindow settings, sudoers, and SSH authorized_keys.

**Output files.** `data/Users_Accounts.csv`, `Users_GroupMembers.csv`, `Users_LoginHistory.csv`, `Users_LoginWindow.csv`, `Users_Sudoers.csv`, `Users_SSHAuthorizedKeys.csv`.

**Key fields.** User, UID, RealName, Home, Shell, Hidden, Admin, SecureToken, Created_UTC, PasswordLastSet_UTC, FailedLogins, LastFailedLogin_UTC.

**Heuristics.** UID-0 non-root; hidden users; auto-login; NOPASSWD; accounts created in the last 30 days.

**Related switches.** Stage1 / All. Needs root for most of this data.

### 6.5 SystemInfo

**What it collects.** OS build, model, serial, boot time, SIP, authenticated root, Gatekeeper, FileVault, Secure Boot, XProtect / XProtect Remediator / MRT versions, and software-update settings.

**Output files.** `data/SystemInfo_Info.csv` (Item, Value rows).

**Key fields (Item names).** ProductName, ProductVersion, BuildVersion, Architecture, Model, SerialNumber, BootTime_UTC, TimeZone, CollectedAt_UTC, LocalUTCOffset, SIP, AuthenticatedRoot, Gatekeeper, FileVault, SecureBoot, XProtectVersion, XProtectRemediatorVersion, MRTVersion, and related keys.

**Heuristics.** SIP, authenticated root or Gatekeeper off; FileVault off; reduced security / Secure Boot.

**Related switches.** Stage1 / All.

### 6.6 Persistence

**What it collects.** launchd across all scopes (including SMAppService in app bundles): Label, Program, arguments, RunAtLoad, KeepAlive, StartInterval, StartCalendarInterval, WatchPaths, signature, owner, mtime, SHA256; `launchctl` state; cron, at, periodic; emond; login/logout hooks; **BTM (`sfltool dumpbtm`)**; StartupItems; rc files; shell init files; authorization plugins and mechanisms; folder actions; apps reopened at login.

**Output files.** `data/Persistence_LaunchItems.csv`, `Persistence_Cron.csv`, `Persistence_AtJobs.csv`, `Persistence_Periodic.csv`, `Persistence_OtherPersistence.csv`, `Persistence_BackgroundItems.csv`, `Persistence_ShellInitFiles.csv`, `Persistence_AuthPlugins.csv`, `Persistence_AuthMechanisms.csv`.

**Key fields.** Scope, User, Plist, Label, Program, ProgramArguments, RunAtLoad, KeepAlive, schedule keys, Disabled, Signing, TeamID, PlistOwner, PlistModified_UTC, PlistSHA256; BTM Name, Type, Disposition, Developer, TeamID, ExecutablePath.

**Heuristics.** tmp or hidden programs; interpreters; `DYLD_INSERT_LIBRARIES`; unsigned or missing programs; hooks; emond; BTM items without a Team ID.

**Related switches.** Stage2 / All. `--quick` skips codesign and hash. Needs root for system launchd, BTM and other users' agents.

### 6.7 Extensions

**What it collects.** Loaded and installed kernel extensions, and system extensions.

**Output files.** `data/Extensions_LoadedKexts.csv`, `Extensions_InstalledKexts.csv`, `Extensions_SystemExtensions.csv`.

**Key fields.** Name, Version, UUID; Path, BundleID, Signing, Authority, TeamID; Enabled, Active, State.

**Heuristics.** Third-party or unsigned kexts; network or Endpoint Security system extensions.

**Related switches.** Stage2 / All.

### 6.8 Profiles

**What it collects.** Configuration profiles, MDM enrollment, and managed preferences.

**Output files.** `data/Profiles_Profiles.csv`, `Profiles_ManagedPreferences.csv`.

**Key fields.** Scope, Identifier, Name, Organization, InstallDate, PayloadTypes; managed-preference Path, Modified_UTC.

**Heuristics.** Root-CA, proxy, VPN, DNS or content-filter payloads.

**Related switches.** Stage2 / All. Needs root for `profiles show -all`.

### 6.9 TCC

**What it collects.** Privacy grants from the system and per-user `TCC.db` (service, client, allowed or denied, last modified).

**Output files.** `data/TCC_Grants.csv`.

**Key fields.** Scope, Database, Service, Client, ClientType, Auth, AuthReason, LastModified_UTC, IndirectObject.

**Heuristics.** Full Disk Access, Accessibility, Screen Recording or Input Monitoring given to unusual binaries.

**Related switches.** Stage2 / All. **Full Disk Access is required.** Without it this collector is Partial and the gap is in `PermissionErrors.csv`.

### 6.10 Applications

**What it collects.** App bundles in `/Applications`, `~/Applications` and `/System/Applications` (bundle id, version, signature, notarization via `spctl`, quarantine, date added) and pkg receipts.

**Output files.** `data/Applications_Apps.csv`, `Applications_Packages.csv`.

**Key fields.** Scope, User, Path, BundleID, Version, Executable, Signing, Authority, TeamID, Gatekeeper, Quarantine, DateAdded_UTC; PackageID, Version, InstallTime_UTC.

**Heuristics.** Unsigned or rejected apps; remote-access tools; apps added recently.

**Related switches.** Stage2 / All. `--quick` skips codesign, hash and `spctl` (and `spctl` may otherwise contact Apple's servers for apps without a stapled ticket).

### 6.11 Firewall

**What it collects.** Application Firewall state and app rules, plus pf info, rules, NAT and anchors.

**Output files.** `data/Firewall_AppFirewall.csv`, `Firewall_AppRules.csv`, `Firewall_PfAnchorFiles.csv`. Raw `pfctl` output is under `raw/Firewall/`.

**Key fields.** Setting, Value; Application, Rule; Path, Modified_UTC.

**Heuristics.** Firewall off; pf redirect rules.

**Related switches.** Stage2 / All. Needs root for pf.

### 6.12 Sharing

**What it collects.** SSH, Screen Sharing, ARD, Remote Apple Events, SMB/AFP and other sharing services; share list; sshd configuration.

**Output files.** `data/Sharing_Services.csv`, `Sharing_Shares.csv`.

**Key fields.** Service, Label, LoadedOrListening, Detail; share Name, Path.

**Heuristics.** Remote services enabled; `PermitRootLogin yes`.

**Related switches.** Stage2 / All.

### 6.13 Devices

**What it collects.** Currently attached USB, Thunderbolt and Bluetooth devices (`system_profiler`), volumes, disks and printers. macOS has **no** persistent USBSTOR-style registry; historical device use is only whatever UnifiedLogs still holds.

**Output files.** `data/Devices_Devices.csv`, `Devices_Volumes.csv`, `Devices_Printers.csv`.

**Key fields.** Bus, Name, VendorID, ProductID, Serial, Manufacturer; Device, MountPoint, FSType, Options.

**Heuristics.** External volumes mounted (your collection stick will appear — document it).

**Related switches.** Stage2 / All.

### 6.14 UnifiedLogs

**What it collects.** 13 targeted `log show` queries for the last N days (default 7, `--quick` 1, or `--log-days`), capped at 2000 lines per query (200 with `--quick`), plus tails of classic text logs. Queries cover sudo, sshd, login/auth, Gatekeeper, XProtect, TCC, BTM, USB, mounts, remote access, installs, osascript and MDM.

**Output files.** `data/UnifiedLogs_Events.csv`. Raw query output is under `raw/UnifiedLogs/`.

**Key fields.** Query, Timestamp_UTC, Process, PID, Message.

**Heuristics.** Failed sudo; SSH brute force or accepted logins; XProtect detections; Gatekeeper blocks.

**Related switches.** Stage3 / All. `--skip-logs` leaves this collector out. `--log-days N` and `--quick` change the window and cap. This is usually the slowest collector. Unified logs are retention-limited and are not a full archive; use `log collect` separately if you need one.

### 6.15 InstallHistory

**What it collects.** `/Library/Receipts/InstallHistory.plist` and `softwareupdate --history`.

**Output files.** `data/InstallHistory_Installs.csv`.

**Key fields.** Date_UTC, DisplayName, DisplayVersion, ProcessName, PackageIdentifiers.

**Heuristics.** Installs this month outside the App Store / Software Update.

**Related switches.** Stage3 / All.

### 6.16 Quarantine

**What it collects.** Per-user `QuarantineEventsV2` (download history, including non-browser apps).

**Output files.** `data/Quarantine_Events.csv`.

**Key fields.** User, Timestamp_UTC, AgentName, AgentBundleID, DataURL, OriginURL, SenderName, SenderAddress, TypeNumber, EventID.

**Heuristics.** Bare-IP or abused file-sharing download sources.

**Related switches.** Stage3 / All. `--quick` caps rows at 500 (default 5000).

### 6.17 ShellHistory

**What it collects.** zsh, bash, sh, python, node, mysql and psql histories (including root) with zsh/bash timestamps, plus hashed copies of the history files.

**Output files.** `data/ShellHistory_Commands.csv`, `ShellHistory_Files.csv`. Copies: `shellhistory/<user>/`.

**Key fields.** User, File, LineNo, Timestamp_UTC, Command; File, SizeBytes, Modified_UTC, SHA256, Lines.

**Heuristics.** Download-and-execute, quarantine removal, keychain dumping, disabling security controls.

**Related switches.** Stage3 / All. Needs root for other users and root's own history.

### 6.18 RecentFiles

**What it collects.** Downloads (WhereFroms, quarantine), Trash, staging directories (`/tmp`, `/Users/Shared`, `/var/tmp`), shared file lists (`.sfl2` / `.sfl3` copied, not decoded), Finder Go-To history, KnowledgeC app usage, and Spotlight recently used.

**Output files.** `data/RecentFiles_Downloads.csv`, `RecentFiles_Trash.csv`, `RecentFiles_SharedFileLists.csv`, `RecentFiles_FinderHistory.csv`, `RecentFiles_SpotlightRecentlyUsed.csv`, `RecentFiles_StagingDirs.csv`, `RecentFiles_KnowledgeC.csv`.

**Key fields.** Path, SizeBytes, Modified_UTC, WhereFroms; Spotlight LastUsed_UTC; KnowledgeC Database, Start_UTC, End_UTC, Stream, Value.

**Heuristics.** Executables or scripts in staging folders.

**Related switches.** Stage3 / All. `--browser-days` (and `--quick`, which uses 7 days) bounds staging dirs, Spotlight and KnowledgeC. `--quick` also skips the Spotlight query. **FDA** is required for Trash, Downloads and KnowledgeC. KnowledgeC is much less populated on macOS 14+ (Apple moved to Biome / SEGB, which is not parsed). The Biome folders are not collected. Without FDA, `~/Downloads` and `~/Desktop` are skipped on purpose to avoid a TCC prompt.

### 6.19 Browsers

See [section 8](#8-browsers). Stage3 / All. Switches: `--no-browser-data`, `--skip-browser-history`, `--browser-raw-copy`, `--browser-days`, `--quick`.

---

## 7. Memory capture

**Apple Silicon (M1–M4).** Full physical RAM acquisition from a live system is **not possible** with public tools. The kernel protects physical memory, and loading a third-party kext to map it needs reduced security plus a reboot, which destroys the evidence. MacForensics records `NotPossible` in `data/MemoryCapture_Acquisition.csv` and always collects volatile state: `vm_stat`, swap, top-by-memory, all open files (`lsof`), swapfiles, hibernatemode and boot-args. The Processes and Network collectors complement this.

**Intel.** With `--capture-memory`, the first executable found among `tools/osxpmem.app/osxpmem`, `tools/osxpmem` and `tools/memcapture` is run as `<tool> -o memory/<host>_mem.aff4`. Free space must be at least 1.1 × RAM. The tool and image are hashed. osxpmem relies on a kext and **usually fails on macOS 11+ with SIP enabled**. Expect `Failed` and check `memory/acquisition_console.txt`. A commercial tool with a supported driver may be required. **Nothing is bundled.** Follow your organization's approval and record the tool's SHA256.

**No process memory dumps.** There is no procdump equivalent on a stock Mac. `lldb` / `gcore` are not invoked.

**Output files.** `data/MemoryCapture_Volatile.csv`, `MemoryCapture_SwapFiles.csv`, `MemoryCapture_Acquisition.csv`. Optional image under `memory/`.

```bash
# Always safe: MemoryCapture runs in a default collection and records volatile state.
# On Apple Silicon Acquisition.Status is NotPossible; Processes/Network still capture running state.
sudo ./run-macforensics.sh --timeline
```

```bash
# Intel only: attempt a RAM image, then continue the rest of the collection.
sudo ./run-macforensics.sh --capture-memory --timeline
```

```bash
# RAM-step only (volatile state, plus an image attempt if --capture-memory is set).
sudo ./run-macforensics.sh --stage Memory --capture-memory
```

MemoryCapture runs **first** in a default (`All`) run (order of volatility). A RAM image is usually far too large for RTR `get`, so plan another transfer path.

---

## 8. Browsers

The `Browsers` collector covers Safari, Chrome, Edge, Brave, Vivaldi, Opera / Opera GX, Arc, Chromium and Firefox, for every local user.

**Inventory.** Installed browsers with version and signature, profiles, default browser (LaunchServices handler for `https`), and managed policies (`/Library/Managed Preferences`, Firefox `policies.json`).

**Safari.** `History.db` (visits; local vs iCloud-synced), `Downloads.plist`, settings (home page, fraud warning, and similar), extensions (`pluginkit` as the user, plus `Extensions.plist`). `Cookies.binarycookies` is recorded but **not parsed** (metadata only; raw copy with `--browser-raw-copy`). Safari data needs **Full Disk Access**.

**Chromium family.** History (visits, downloads including URL chain and danger type, keyword searches), cookie metadata (host, name, created / expires / last access), login metadata (origin, username, created, times used), autofill / saved-card **counts only**, extensions (manifest + Secure Preferences: install time, from_webstore, state; localized names), settings (home page, startup URLs, search engine, proxy).

**Firefox.** `places.sqlite` (visits, downloads), cookie metadata, `logins.json` (hostname and times only; usernames are encrypted and not read), `extensions.json` (id, name, version, active, source, signedState, permissions), `prefs.js` / `user.js` (home page, proxy, signature enforcement).

Each database is **copied first** (with `-wal` / `-shm`) into the case `state/tmp` folder and queried there. The original is never opened. Copies are deleted unless `--browser-raw-copy` is set, or `sqlite3` is missing (then raw copies are kept automatically).

**Privacy.** Parsed output **never** contains cookie values, passwords, payment-card data or session tokens. Raw copies **do** contain secrets — treat `browsers/raw/` as sensitive evidence.

**Time conversions** (all output in UTC): Safari / Quarantine / KnowledgeC = seconds since 2001-01-01; Chromium = microseconds since 1601-01-01; Firefox = microseconds since 1970 (cookie expiry in seconds or milliseconds). These conversions were checked on synthetic databases.

**Output files.** `data/Browsers_Inventory.csv`, `Browsers_Profiles.csv`, `Browsers_History.csv`, `Browsers_Downloads.csv`, `Browsers_Searches.csv`, `Browsers_Cookies.csv`, `Browsers_Logins.csv`, `Browsers_Extensions.csv`, `Browsers_Settings.csv`, `Browsers_RawCopies.csv`, `Browsers_Status.csv`.

**Heuristics.** Off-store extensions with risky permissions; proxies; dangerous, HTTP or bare-IP downloads; disabled fraud warning.

**Caps.** 5000 history rows per profile (500 with `--quick`), and the `--browser-days` window (default 30).

```bash
# Browsers as part of a full run (FDA recommended for Safari).
sudo ./run-macforensics.sh --timeline
```

```bash
# Last 7 days only, keep hashed raw databases (sensitive).
sudo ./run-macforensics.sh --modules Browsers --browser-days 7 --browser-raw-copy
```

```bash
# Inventory, extensions and settings only — no history, downloads, cookies or logins.
sudo ./run-macforensics.sh --skip-browser-history
```

```bash
# Skip the Browsers collector entirely (for example during a tight RTR Stage3).
sudo ./run-macforensics.sh --stage Stage3 --resume --no-browser-data
```

There is no Internet Explorer or legacy Edge on macOS; those artifacts exist only in WinForensics.

---

## 9. Timeline

`--timeline` (and any run with `--stage Stage3`) builds `timeline.csv` (and `.json`) plus a Timeline section in `report.html`.

**Sources.** Process starts; launchd plist mtimes; account creation and failed logins; boot and Setup Assistant times; TCC changes; app date added; pkg installs; InstallHistory; Quarantine events; shell commands with timestamps; Downloads and staging-folder mtimes; KnowledgeC app usage; Spotlight last-used; unified log events; known Wi-Fi networks; and browser visits, downloads, searches and extension installs.

**Columns.** Timestamp, Source, EventType, Description, Artifact.

All timestamps are **UTC** (`YYYY-MM-DD HH:MM:SS`), newest first. Local times from `ps` and `log show` are converted using their own offsets. The local offset at collection time is recorded in `SystemInfo_Info.csv` (`LocalUTCOffset`). "Plist modified" and "file modified" events are mtimes, which can be tampered with.

The CSV is complete. The report shows the newest 5,000 rows with a **source** dropdown and a **search** box.

```bash
sudo ./run-macforensics.sh --timeline
```

How to use it: filter by Source, search for the indicator, and work outward from the first High finding. Do not mistake the tool's own bash, sqlite3, codesign, `spctl`, `log` or `sudo` events for attacker activity — record the time you ran the collection.

---

## 10. Report and findings

Open `report.html` on the analysis machine.

1. **Header.** Host, OS, user, root flag, **Full Disk Access: yes/no**, generation time. Warnings appear if the run was not root or FDA was missing.
2. **Summary cards.** One per collector: row count, status (`OK` / `Partial` / `Error`) and seconds.
3. **Permission errors.** Read this before trusting empty Safari, TCC, KnowledgeC or Trash sections.
4. **Suspicious findings.** High, Medium and Low counters, plus a filterable table sorted by severity.
5. **Timeline** (if built). Source dropdown and full-text search.
6. **Browsers** (if collected). Inventory, extensions, downloads, history, plus settings and cookie/login metadata, with a privacy note.
7. **Collector details.** Collapsible per collector and dataset. HTML tables cap at **500 rows**; the CSVs are complete.

`collector_status.csv`: `OK` means finished with no permission problems; `Partial` means finished but some items could not be read (see the Note column and `PermissionErrors.csv`); `Error` means the collector failed or hit its 1500 s limit — `--resume` will run it again.

### 10.1 Severities

Severities are **heuristic leads, not verdicts**. Check each row against the raw dataset.

| Severity | Meaning | Examples | Analyst action |
|---|---|---|---|
| **High** | Strong persistence or attack indicator | Unsigned or missing launchd programs in unusual paths, `DYLD_INSERT_LIBRARIES`, deleted binary still running, SIP / Gatekeeper off, XProtect detections, download-and-execute in shell history, off-store browser extension with risky permissions, executable downloaded from a bare IP or over HTTP | Triage now; consider containment |
| **Medium** | Suspicious or weakening configuration | FileVault off, hidden users, NOPASSWD sudo, third-party kexts, remote sharing enabled, proxy or PAC, force-installed or risky extensions, quarantine events from file-sharing sites, failed sudo or SSH noise | Investigate in context |
| **Low** | Informational or hygiene | Recently added apps, external volume mounted (including your USB stick), accounts created this month, unsigned user apps | Review if related to the incident |

Expect false positives: MDM tools, developer machines, and legitimate remote-support software.

### 10.2 Triage tips

1. Read **Permission errors** and `collector_status.csv` first so you know what is missing.
2. Work High findings first, then the timeline around those timestamps, then the raw CSV.
3. For browsers, start with `Browsers_Status.csv` and `Browsers_Extensions.csv`.
4. Confirm persistence findings against `Persistence_LaunchItems.csv` and the raw `sfltool` / `launchctl` output under `raw/Persistence/`.

```bash
# Open the report on the analysis machine (macOS).
open ./report.html
```

```bash
# Findings, then permission gaps.
column -s, -t data/SuspiciousFindings.csv | less -S
column -s, -t data/PermissionErrors.csv | less -S
```

---

## 11. CrowdStrike Falcon RTR

> Not tested in a Falcon tenant. Command syntax follows the documented RTR `runscript` / `put` / `get` workflow. Confirm the limits (script timeout, `get` size limit, output size) and your role permissions in your console before relying on them.

RTR runs scripts as **root** with no TTY and no `SUDO_USER`, so RTR mode turns on automatically (`--rtr` forces it). Output goes to `/tmp/MacForensics/<HOST>_<yyyymmdd_HHMMSS>/`, then an archive (`.zip` via `zip` or `ditto`, else `.tar.gz`) plus `.sha256`. stdout is a compact summary. The Falcon sensor normally holds **Full Disk Access**. If `/tmp/MacForensics` already exists as a symlink or is owned by another user, the run refuses to start.

### 11.1 Build and upload (once)

```bash
# From the MacForensics folder. Writes rtr/macforensics-rtr.sh (libs and modules inlined, bash 3.2).
# The build script prints the SHA256. Rebuild and re-upload whenever modules change.
./build/build-rtr.sh
```

In Falcon: *Response scripts and files* → **Custom scripts** → new script, platform **Mac**, language **Bash** (or *Shell*). Paste or upload `rtr/macforensics-rtr.sh`, name it `MacForensics`.

Keep `-Timeout` a little below the console wait (for example 540 s versus 600 s).

### 11.2 Staged collection (recommended)

Unlike WinForensics, later stages do **not** auto-resume. Always pass `--resume` (or `--resume-folder`) from Stage2 onwards.

```
runscript -CloudFile="MacForensics" -CommandLine="--stage Stage1" -Timeout=540
```

```
runscript -CloudFile="MacForensics" -CommandLine="--stage Stage2 --resume" -Timeout=540
```

```
runscript -CloudFile="MacForensics" -CommandLine="--stage Stage3 --resume" -Timeout=540
```

```
# If Stage3 may time out, use a shorter log window and skip history parsing, then get the archive.
runscript -CloudFile="MacForensics" -CommandLine="--stage Stage3 --resume --quick" -Timeout=540
get /tmp/MacForensics/<HOST>_<ts>.zip
```

The report, manifest and archive are rebuilt after every stage, so the **last** archive holds everything collected so far.

### 11.3 Resume after a timeout

```
# Re-run Stage3; finished collectors are skipped, failed ones run again.
runscript -CloudFile="MacForensics" -CommandLine="--stage Stage3 --resume" -Timeout=540
```

```
# UnifiedLogs only, last 2 days (this is usually the slow part).
runscript -CloudFile="MacForensics" -CommandLine="--resume --modules UnifiedLogs --log-days 2" -Timeout=540
```

```
# Browsers only, after the rest of Stage3 already finished.
runscript -CloudFile="MacForensics" -CommandLine="--resume --modules Browsers" -Timeout=540
```

```
# Poll status and the summary from a live-response prompt.
runscript -Raw=```cat /tmp/MacForensics/*/status.txt```
runscript -Raw=```ls -la /tmp/MacForensics```
runscript -Raw=```cat /tmp/MacForensics/<HOST>_<ts>/summary.txt```
```

### 11.4 Detached mode (unverified)

`--detach` relaunches the script with `nohup` in RTR mode and returns at once. Console output goes to `/tmp/MacForensics/detached_console.txt`. Whether the sensor allows a child process to outlive the `runscript` session is **unverified**. If `status.txt` stays `RUNNING` and `collection.log` stops growing, switch to the staged method.

```
runscript -CloudFile="MacForensics" -CommandLine="--detach --timeline" -Timeout=30
runscript -Raw=```cat /tmp/MacForensics/*/status.txt```
```

### 11.5 Memory over RTR

`put` an approved tool into `/tmp/MacForensics/tools/` (Intel only), then:

```
runscript -CloudFile="MacForensics" -CommandLine="--stage Memory --capture-memory" -Timeout=600
```

On Apple Silicon this records `NotPossible` and collects volatile data only. A RAM image is usually far too large for `get`, so plan another transfer path.

### 11.6 Retrieve, verify, clean up

```
get /tmp/MacForensics/<HOST>_<ts>.zip
runscript -Raw=```cat /tmp/MacForensics/<HOST>_<ts>.zip.sha256```
```

Do this only after `get` has completed and the hash is verified:

```
runscript -CloudFile="MacForensics" -CommandLine="--cleanup" -Timeout=60
```

`--cleanup` deletes `/tmp/MacForensics` only when it resolves to exactly `/tmp/MacForensics` or `/private/tmp/MacForensics` and is not a symlink. Check the `get` file-size limit in your tenant. If the archive is too large, re-run with `--quick`, `--skip-browser-history` or `--skip-logs`, or retrieve `report.html` and `data/` separately.

---

## 12. Output structure and evidence handling

```
<HOST>_<timestamp>/
  report.html            self-contained report: dashboard, findings, permission errors, timeline, browsers, collector details
  data/*.csv / *.json    one pair per dataset (<Module>_<Dataset>), SuspiciousFindings.csv, PermissionErrors.csv
  raw/<Module>/*.txt     raw command output (system_profiler, launchctl, sfltool dumpbtm, log show, pfctl, ...)
  shellhistory/<user>/   hashed copies of shell history files
  browsers/raw/          only with --browser-raw-copy or when sqlite3 is missing (SENSITIVE)
  memory/                only with --capture-memory (Intel)
  timeline.csv / .json   with --timeline or Stage3
  collector_status.csv   status (OK / Partial / Error), seconds, rows, note per collector
  collection.log  summary.txt  status.txt (RUNNING/DONE)  manifest_sha256.txt
  state/                 resume state + temp (excluded from the archive and the manifest)
<HOST>_<timestamp>.zip (or .tar.gz) + .sha256
```

With sudo, the case folder is chowned back to the invoking user at the end.

### 12.1 Extract the archive, open the report, read CSVs

```bash
# Zip (default).
unzip HOST01_20261201_140000.zip -d HOST01_20261201_140000
cd HOST01_20261201_140000
open ./report.html          # macOS analysis machine
# xdg-open ./report.html    # Linux analysis machine
```

```bash
# tar.gz fallback.
tar -tzf HOST01_20261201_140000.tar.gz | head
tar -xzf HOST01_20261201_140000.tar.gz
```

### 12.2 Verify hashes

```bash
# After every transfer. No output from the grep means every file is OK.
cd HOST01_20261201_140000
shasum -a 256 -c manifest_sha256.txt | grep -v ': OK$'
```

```bash
# Compare the archive with its sidecar hash (also printed in summary.txt / RTR stdout).
shasum -a 256 -c HOST01_20261201_140000.zip.sha256
```

`report.html`, `timeline.csv` and the manifest are rebuilt on every staged or resume run, so check against the **latest** manifest. `browsers/raw/` can contain cookie values and encrypted password blobs — restrict access and do not attach it to tickets or chat.

### 12.3 Chain of custody

**Record for every collection:** case ID, host, analyst; UTC start and end time (`collection.log`, `CollectedAt_UTC` and `LocalUTCOffset` in `SystemInfo_Info.csv`); collection method (USB / RTR) and stick ID; SHA256 of the archive, any memory image, and any third-party tool used; whether FDA was granted and when it was revoked; where the evidence is stored.

**What the tool does not do.** It never writes outside the case folder and never changes settings, launchd state, TCC, or user files. It never opens browser, TCC, Quarantine or KnowledgeC databases in place; it copies each one (with `-wal` / `-shm`) into `state/tmp`, queries the copy, and deletes the copy afterwards. It never reads cookie values, passwords, keychains or payment data in parsed output.

**What it does leave behind** (normal for live response; document it):

- Process executions (bash, sqlite3, codesign, spctl, plutil, log, lsof, system_profiler, and others) in the unified log and EDR telemetry, plus `sudo` entries in the auth log.
- A mount record for the collection USB stick (also flagged Low in Devices).
- `spctl` assessments can update the system policy cache, and `mdls` / `mdfind` query Spotlight.
- Hashing reads every running binary and launchd program, which may update access times where they are tracked.
- RTR mode: files under `/tmp/MacForensics` until `--cleanup`.
- Granting Terminal Full Disk Access is a TCC change on the suspect Mac. Note the time and revoke it afterwards if policy requires.

### 12.4 Recommended workflow

1. Open a case and get approval for live response (and FDA / memory capture if needed).
2. Pick the method: USB (`sudo ./run-macforensics.sh`) or RTR (staged, or detached if you accept the unverified behaviour).
3. Collect volatile data first. The default order does this (memory → processes → network → …).
4. Record the archive hash from the summary, transfer the archive, and **verify the manifest**.
5. Triage `report.html`: **Permission errors** first, then High findings, then the timeline around them, then the raw CSVs.
6. Note the tool's own footprint in the case notes. Revoke Terminal's FDA if you granted it. Run `--cleanup` (RTR) after verification.
7. Escalate to imaging or containment as needed.

---

## 13. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| "Permission denied" when starting `./run-macforensics.sh` | The stick (often exFAT) dropped the execute bit | `sudo bash run-macforensics.sh` |
| Many `Partial` collectors; "Full Disk Access not detected" | Terminal / iTerm / the sensor lacks FDA, or Terminal was not restarted after it was granted | Grant FDA, quit and reopen Terminal, re-run with `--resume` so only gaps are retried. Under RTR, check the sensor's FDA profile. |
| A consent pop-up appeared on the user's screen | A TCC-protected path was touched without FDA | This should not happen for Downloads and Desktop (they are skipped without FDA). If it does, note it in the case log; the collector keeps going. |
| UnifiedLogs takes a long time or times out (1500 s) | 13 `log show` queries over several days | `--quick` (1 day), `--log-days 2`, `--skip-logs`, or `--resume --modules UnifiedLogs --log-days 3` |
| Safari data is empty | Safari is behind TCC | You need FDA. Check `Browsers_Status.csv` and `PermissionErrors.csv`. |
| "sqlite3 not found" | Unusual: macOS ships `/usr/bin/sqlite3` | Browser databases are raw-copied to `browsers/raw/` for offline parsing. Treat that folder as sensitive. |
| A collector shows `Error` | Command failed or hit the module timeout | Read `collection.log` (it holds the collector's stderr), then re-run with `--resume` (failed collectors run again). |
| `--cleanup` refuses, or "Nothing to clean" | Path is not exactly `/tmp/MacForensics` (or `/private/tmp/MacForensics`), or it is a symlink | This guard is on purpose. USB output is never deleted by `--cleanup`. |
| Run refused to start in `/tmp/MacForensics` | The directory is a symlink or owned by another user | Inspect and remove it, or use `--output`. |
| Stage2 or Stage3 wrote a new case folder | `--resume` was omitted | Later stages do not auto-resume. Pass `--resume` or `--resume-folder`. |
| `--modules` rejected a name | Typo or a Windows collector name | The script exits and prints valid names. Use `Persistence`, not `ScheduledTasks`. |
| Memory `NotPossible` or `Failed` | Apple Silicon, or osxpmem blocked by SIP on Intel | Expected. Use volatile artifacts. See [section 7](#7-memory-capture). |
| `spctl` hangs or needs a network | Notarization check contacts Apple for apps without a stapled ticket | Use `--quick` on isolated networks. |
| Archive missing | `--no-archive`, or zip/ditto/tar all failed | Check `collection.log`. Try `--archive-format tar`. The case folder itself is still the evidence. |
| Running it against a mounted disk image | Not supported | MacForensics reads the live system (`/Users`, `/Library`, live commands). |

---

## 14. FAQ

**Does MacForensics collect passwords or cookie values?**
No, not in parsed CSV or JSON. Cookie tables are host, name and timestamps only. Login tables are origin, username and times (Firefox usernames are encrypted and not read). **Raw database copies** (`--browser-raw-copy`, or the no-`sqlite3` fallback) *can* contain those secrets. Use `--skip-browser-history` or `--no-browser-data` if you need to avoid that.

**Why is Full Disk Access required if I already used sudo?**
TCC is separate from root. Even root cannot read Safari, TCC.db, KnowledgeC or other users' protected folders unless the responsible app has FDA. The tool records gaps instead of prompting the user.

**Should it look back 30 days for browsers?**
Yes, 30 is the default. Override with `--browser-days 7` (or another non-negative integer). The same value also bounds staging dirs, Spotlight and KnowledgeC.

**Is there a password-protected output archive?**
Not built in. Apply your evidence-store encryption after you verify the manifest and the `.sha256` sidecar.

**Does this replace a disk image?**
No. It is live triage, not a substitute for a full disk image or a logical collection (for example aftermath, mac_apt, or AXIOM). If the case may go to legal or HR, follow your organization's evidence-handling procedure first.

**Can I test this on Linux?**
Yes, with caveats. `tests/run-linux-test.sh` builds synthetic Safari, Chrome, Firefox, Quarantine, KnowledgeC and TCC data (`tests/make_fixtures.py`) and runs the collector against it. Test-only hooks: `MF_USERS_ROOT` (fake `/Users`), `MF_TEST_PATH` (prepend, for example, a macOS-compatible awk), `MF_NO_PYTHON=1` (force the awk-only path). That is not a substitute for a lab Mac.

---

## Appendix A: Known limitations

- **Not yet validated on real macOS hardware or in Falcon RTR.** Output parsing for `lsof -F`, `sfltool dumpbtm`, `profiles show`, `systemextensionsctl`, `kmutil`, `pluginkit`, `system_profiler` and `log show --style syslog` follows the documented formats but has not been run against live output. Apple changes these between releases; raw output is always kept in `raw/<Module>/`, so nothing is lost if a parser misses fields.
- **Full Disk Access** is required for Safari, TCC, KnowledgeC, Trash, Downloads/Desktop and some per-user Library data. Root alone is not enough. Gaps are listed in `PermissionErrors.csv`.
- **Memory:** no full RAM capture on Apple Silicon. On Intel it depends on a user-supplied tool that usually fails with SIP on macOS 11+. No process dumps.
- **Unified logs** are retention-limited (often days to a few weeks) and queried with targeted predicates only, capped per query (2000 lines, 200 with `--quick`). They are not a full log archive; use `log collect` separately if you need one.
- **USB history:** macOS keeps no persistent device registry. Only currently attached devices plus what the unified log still holds.
- **KnowledgeC** is much less populated on macOS 14+ (Apple moved to Biome / SEGB, which is not parsed). The Biome folders are not collected.
- **Safari:** `Cookies.binarycookies` is not parsed (metadata only; raw copy with `--browser-raw-copy`). Safari's extensions are listed through `pluginkit` and `Extensions.plist` (best effort). Shared file lists (`.sfl2` / `.sfl3`) and BTM files are copied, not decoded.
- **Notarization check** (`spctl -a`) may contact Apple's servers for apps without a stapled ticket. Use `--quick` to skip it on isolated networks.
- **Reporting caps.** HTML tables show 500 rows and the timeline 5000; the CSVs are complete. Browser history is capped at 5000 rows per profile (500 with `--quick`) and by `--browser-days` (default 30).
- **Raw browser database copies contain secrets** (cookie values, encrypted password blobs) and must be handled as sensitive evidence.
- **`--detach` after `runscript` returns** is unverified on real sensors.
- **Not included:** disk imaging, FSEvents, Biome, Apple Unified Log archive export, keychain analysis, iCloud / Mail / Messages content, Time Machine.

---

## Appendix B: Changelog

### Documentation (2026-12-01)

- Reorganised this KB into numbered sections with a table of contents, a parameter table with examples, one subsection per collector, and more copy-paste command examples. README and `docs/RTR.md` were aligned with the same structure.

### 1.0.0 (2026-11-30)

- First release: 19 collectors with feature parity to WinForensics 1.5.0 where macOS has an equivalent (see Appendix C), staged/resumable runs, RTR mode, timeline, browsers, HTML report, manifest and archive.

---

## Appendix C: Parity with WinForensics 1.5.0

| WinForensics | MacForensics | Notes |
|---|---|---|
| SystemInfo | SystemInfo | SIP / SSV / Gatekeeper / FileVault / Secure Boot / XProtect replace TPM / Secure Boot / hotfixes |
| Users | Users | Plus SecureToken, hidden users, sudoers, SSH keys |
| RegistryPersistence, ScheduledTasks, StartupFolders, WMIPersistence, Services | Persistence | launchd (agents, daemons, SMAppService), BTM, cron, at, periodic, emond, hooks, auth plugins, shell init files |
| Drivers | Extensions | kexts and system extensions |
| Applications | Applications | Plus notarization (`spctl`), quarantine xattr, pkg receipts |
| Processes / Network / Firewall / Shares | Processes / Network / Firewall / Sharing | Application Firewall plus pf; remote-access services |
| USBHistory | Devices + UnifiedLogs (`usb`, `mounts`) | macOS keeps no USBSTOR-style registry; history comes from unified logs (retention-limited) |
| EventLogs | UnifiedLogs | 13 targeted predicates |
| Defender | SystemInfo (XProtect) + UnifiedLogs (`xprotect`, `gatekeeper`) | no exclusion lists exist on macOS |
| BitLocker | SystemInfo (FileVault) | |
| Prefetch / RecentFiles | RecentFiles (KnowledgeC, Spotlight, shared file lists, Downloads) + InstallHistory | |
| PSHistory | ShellHistory | |
| — | Profiles, TCC, Quarantine | macOS-specific additions |
| Browsers (Chromium, Firefox, IE / legacy Edge) | Browsers (Safari, Chromium family, Firefox) | IE / legacy Edge do not exist on macOS |
| MemoryCapture (WinPmem / DumpIt) | MemoryCapture | Apple Silicon: impossible; Intel: user tool only |
| `-ProcessDumps` | — | **Gap:** no procdump equivalent on a stock Mac |
| `-LoadUserHives` | — | Not needed: every local user's files are read directly (with root and FDA) |
| `-Stage`, `-Resume`, `-Detach`, `-RTR`, `-Cleanup`, `-Zip` / `-NoZip`, `-Quick`, `-Timeline`, browser options | same, GNU-style | Windows-style spellings accepted. Stage2/Stage3 auto-resume within 12 hours is Windows-only; on Mac always pass `--resume`. |

---

## Appendix D: Files in the toolkit

| Path | Purpose |
|---|---|
| `run-macforensics.sh` | Main script: options, environment checks, stages, report, manifest, archive |
| `lib/common.sh` | Helpers: CSV/JSON, timeouts, plist/sqlite/codesign helpers, findings, timeline, permission tracking |
| `lib/report.sh` | HTML report, merges, manifest |
| `modules/*.sh` | 19 collectors (one function `collect_<Name>` each) |
| `build/build-rtr.sh` | Builds the single-file `rtr/macforensics-rtr.sh` |
| `rtr/macforensics-rtr.sh` | Single-file version for RTR (or any one-file deployment) |
| `tools/README.txt` | Optional tools (memory capture); nothing bundled |
| `docs/RTR.md`, `docs/KB-MacForensics.*` | RTR guide, this KB |
| `tests/make_fixtures.py`, `tests/run-linux-test.sh` | Synthetic macOS data and smoke test for non-Mac test boxes |
| `README.md` | Short usage reference |

---

*MacForensics KB · v1.0.0 · Dec 1, 2026 · SOC/IR*
