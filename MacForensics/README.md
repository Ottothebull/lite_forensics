# MacForensics – Live Triage Collector for macOS

Read-only Bash collection tool for live triage of a single Mac, the macOS counterpart of **WinForensics 1.5.0**. Designed to run straight from a USB stick: output is written **next to the script** (`./Output/<HOST>_<timestamp>/`) by default, with a progress bar while collectors run.

- Targets **macOS 13 Ventura, 14 Sonoma and 15 Sequoia** on **Apple Silicon and Intel**.
- Runs on the stock **`/bin/bash` 3.2**. No third-party dependencies: it uses tools that ship with macOS (`sqlite3`, `plutil`, `codesign`, `spctl`, `log`, `lsof`, `system_profiler`, `sfltool`, …).
- `python3` is optional and only used if a real one exists. The `/usr/bin/python3` stub is never started without the Command Line Tools, because it would show an install dialog on the suspect Mac.

> **Status.** Syntax-checked with `bash -n` (bash 5 and bash 3.2.57) and ShellCheck. Tested end to end on Linux against synthetic macOS data (bash 3.2.57 and Apple's `awk` 20200816). **Not yet run on a real Mac or through CrowdStrike Falcon RTR.** Pilot it on a lab Mac first. The full operator guide is **docs/KB-MacForensics.md** (also `.html` / `.pdf`). Falcon detail: **docs/RTR.md**.

## 1. Quick start (USB)

1. Copy the `MacForensics` folder to an **exFAT or APFS** USB stick.
2. On the target Mac, **grant Full Disk Access to Terminal** (System Settings → Privacy & Security → Full Disk Access) if policy allows, then **quit and reopen** Terminal:

```bash
cd /Volumes/<USB>/MacForensics
sudo ./run-macforensics.sh            # or, if the execute bit was dropped: sudo bash run-macforensics.sh
```

3. Open `Output/<HOST>_<timestamp>/report.html` on your **analysis machine**.

**Run with sudo.** Without root the tool warns and continues, but other users' data, BTM/login items, pf, profiles, cron tabs, system logs and TCC will be missing.

**Full Disk Access (TCC).** Even root cannot read TCC-protected data (Safari, TCC.db, KnowledgeC, Mail/Messages, other users' protected folders) unless the *responsible app* (Terminal, iTerm, or the RTR sensor) has Full Disk Access. MacForensics checks this at start (it reads 1 byte of the system TCC.db). Every item it cannot read goes to `data/PermissionErrors.csv` and the **Permission errors** section of the report. The affected collector is marked `Partial`, never silently empty. Without FDA, `~/Downloads` and `~/Desktop` are **skipped on purpose**: touching them would raise a TCC consent prompt on the suspect's screen and could block the run.

If the toolkit was downloaded, you can clear quarantine on the analysis Mac first: `xattr -dr com.apple.quarantine MacForensics`.

## 2. Common commands

```bash
# Quick triage (no codesign/hash/spctl, 1 day of logs, smaller caps).
sudo ./run-macforensics.sh --quick --skip-logs

# Narrow scope.
sudo ./run-macforensics.sh --modules Processes,Network,Persistence,TCC

# Full collection with timeline, custom evidence location.
sudo ./run-macforensics.sh --timeline --output /Volumes/EVIDENCE/IR-042

# Browsers only, last 7 days, keep hashed raw DBs (sensitive).
sudo ./run-macforensics.sh --modules Browsers --browser-days 7 --browser-raw-copy

# Inventory/extensions/settings only.
sudo ./run-macforensics.sh --skip-browser-history

# Intel memory attempt (usually fails with SIP on macOS 11+; Apple Silicon records NotPossible).
sudo ./run-macforensics.sh --capture-memory --timeline

# List every option.
./run-macforensics.sh --help
```

## 3. Options

Long GNU-style options. Windows-style spellings are also accepted (`-Quick`, `-Stage Stage1`, `-BrowserDays=7`, `-SkipEventLogs`, `-OutputPath`, `-NoZip`). `--modules` **overrides** `--stage`. Full descriptions and examples: KB section 5.

| Option | Default | Description |
|---|---|---|
| `--output DIR` | `<script>/Output` (RTR: `/tmp/MacForensics`) | Base output folder |
| `--modules A,B` | all for the chosen stage | Run only these collectors (case-insensitive) |
| `--stage S` | `All` | `All`, `Memory`, `Stage1` (volatile), `Stage2` (persistence/config), `Stage3` (logs, artifacts, browsers; turns timeline on) |
| `--resume` / `--resume-folder DIR` | off | Reuse newest / a given case folder; skip finished collectors; failed ones run again |
| `--quick` | off | No codesign/hash/spctl; logs 1 day/200 lines; browser cap 500/profile; no Spotlight |
| `--timeline` | off (on with Stage3) | `timeline.csv` (UTC, newest first) + searchable Timeline section |
| `--skip-logs` | off | Skip UnifiedLogs |
| `--log-days N` | 7 (quick: 1) | Unified log look-back |
| `--no-browser-data` | off | Skip Browsers |
| `--skip-browser-history` | off | Inventory/extensions/settings only |
| `--browser-days N` | 30 | History/downloads look-back (also staging dirs, Spotlight, KnowledgeC) |
| `--browser-raw-copy` | off | Keep raw browser DBs in `browsers/raw/` (sensitive) |
| `--capture-memory` | off | Try full RAM capture with a user-supplied tool in `tools/` (Intel only) |
| `--tools DIR` | `<script>/tools` (RTR: `/tmp/MacForensics/tools`) | Tools folder |
| `--rtr` / `--no-rtr` | auto (root, no TTY, no `SUDO_USER`) | Force / disable RTR mode |
| `--no-archive` | off | Do not create the `.zip` / `.tar.gz` |
| `--archive-format` (`zip` or `tar`) | `zip` | `zip` (`/usr/bin/zip`, else `ditto`) or `tar` (`.tar.gz`). `state/` is left out except with the `ditto` fallback |
| `--detach` | off | Background run in RTR mode; poll `status.txt` (child lifetime unverified) |
| `--cleanup` | off | Delete `/tmp/MacForensics` only (refuses symlinks and any other path) |

Unlike WinForensics, Stage2/Stage3 do **not** auto-resume — always pass `--resume`. `--cleanup` never deletes USB output.

## 4. Collectors (`modules/*.sh`, in run order)

| Stage | Collector | What it gathers |
|---|---|---|
| Memory | **MemoryCapture** | vm_stat, swap, top, open files, boot-args; optional Intel RAM image |
| 1 | **Processes**, **Network**, **Users**, **SystemInfo** | Running state, sockets, accounts, SIP/Gatekeeper/FileVault/XProtect |
| 2 | **Persistence**, **Extensions**, **Profiles**, **TCC**, **Applications**, **Firewall**, **Sharing**, **Devices** | launchd/BTM/cron, kexts, MDM/profiles, privacy grants, apps, pf, remote services, attached devices |
| 3 | **UnifiedLogs**, **InstallHistory**, **Quarantine**, **ShellHistory**, **RecentFiles**, **Browsers** | Targeted `log show`, installs, download history, shell history, recent files, browsers |

19 collectors. Each runs in a subshell with timing and a 1500 s limit, so one failure never stops the run. Heuristics and output file names: **KB section 6**.

## 5. Memory, browsers, timeline

**Memory.** On **Apple Silicon**, live full RAM acquisition is not possible with public tools. Acquisition status is `NotPossible`; volatile state is still collected. On **Intel**, `--capture-memory` runs the first of `tools/osxpmem.app/osxpmem`, `tools/osxpmem`, `tools/memcapture` as `<tool> -o <case>/memory/<host>_mem.aff4`, after a 1.1 × RAM free-space check. osxpmem generally fails on macOS 11+ with SIP. Nothing is bundled. No process dumps.

**Browsers.** Safari, Chrome, Edge, Brave, Vivaldi, Opera/GX, Arc, Chromium, Firefox. Databases are copied (with `-wal`/`-shm`) and queried from the copy. Parsed output never contains cookie values, passwords, payment cards or session tokens. Safari needs Full Disk Access. `Cookies.binarycookies` is not parsed. Caps: 5000 history rows/profile (500 with `--quick`), last 30 days (`--browser-days`).

**Timeline (`--timeline` or Stage3).** Merges process starts, launchd mtimes, account times, boot, TCC, app dates, installs, quarantine, shell history, recent files, KnowledgeC, Spotlight, unified logs, Wi-Fi and browser events into `timeline.csv` (UTC, newest first). The report shows up to 5000 rows with a source dropdown and search.

Details: KB sections 7–9 and Appendix C (parity with WinForensics).

## 6. Output and evidence

```
<HOST>_<timestamp>/
  report.html            dashboard, findings, permission errors, optional timeline/browsers
  data/*.csv / *.json    one pair per dataset; SuspiciousFindings.csv; PermissionErrors.csv
  raw/<Module>/          raw command output
  shellhistory/<user>/   hashed copies of history files
  browsers/raw/          only with --browser-raw-copy or when sqlite3 is missing (SENSITIVE)
  memory/                only with --capture-memory (Intel)
  timeline.csv/.json     with --timeline / Stage3
  collector_status.csv   OK / Partial / Error, seconds, rows, note
  collection.log  summary.txt  status.txt  manifest_sha256.txt
  state/                 resume state (excluded from archive and manifest)
<HOST>_<timestamp>.zip (or .tar.gz) + .sha256
```

```bash
# Verify after every transfer. No output from the grep means every file is OK.
cd HOST01_20261201_140000
shasum -a 256 -c manifest_sha256.txt | grep -v ': OK$'
shasum -a 256 -c ../HOST01_20261201_140000.zip.sha256
unzip ../HOST01_20261201_140000.zip -d .
open ./report.html
```

With sudo, the case folder is chowned back to the invoking user at the end. Findings are heuristics — verify them by hand. Live triage leaves traces (bash/sqlite3/codesign/`sudo`, USB mount, possibly `spctl` cache). Document the time you ran it, and revoke Terminal's FDA if you granted it. Not a replacement for a disk image or a logical collection (aftermath, mac_apt, AXIOM).

## 7. CrowdStrike Falcon RTR (unverified)

```bash
./build/build-rtr.sh          # -> rtr/macforensics-rtr.sh
```

```
runscript -CloudFile="MacForensics" -CommandLine="--stage Stage1" -Timeout=540
runscript -CloudFile="MacForensics" -CommandLine="--stage Stage2 --resume" -Timeout=540
runscript -CloudFile="MacForensics" -CommandLine="--stage Stage3 --resume --quick" -Timeout=540
get /tmp/MacForensics/<HOST>_<ts>.zip
runscript -CloudFile="MacForensics" -CommandLine="--cleanup" -Timeout=60
```

Always pass `--resume` from Stage2 onwards (no 12-hour auto-reuse). The sensor normally has Full Disk Access. None of this has been tested in a Falcon tenant. Full steps: **docs/RTR.md**.

## Testing on a non-Mac

`tests/run-linux-test.sh` builds synthetic Safari/Chrome/Firefox/Quarantine/KnowledgeC/TCC data (`tests/make_fixtures.py`) and runs the collector against it. Test-only hooks: `MF_USERS_ROOT` (fake `/Users`), `MF_TEST_PATH` (prepend e.g. a macOS-compatible awk), `MF_NO_PYTHON=1` (force the awk-only path).

## Changelog

### Documentation (2026-12-01)
- KB, README and `docs/RTR.md` reorganised with numbered sections, a parameter table, per-collector detail in the KB, and more copy-paste command examples.
### 1.0.0 (2026-11-30)
- First release: 19 collectors with feature parity to WinForensics 1.5.0 where macOS has an equivalent (see the KB, Appendix C), staged/resumable runs, RTR mode, timeline, browsers, HTML report, manifest and archive.
