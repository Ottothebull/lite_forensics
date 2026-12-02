# Running WinForensics through CrowdStrike Falcon Real Time Response (RTR)

RTR runs scripts as **SYSTEM**, non-interactively, with **Windows PowerShell 5.1**, and enforces per-command timeouts. WinForensics has an RTR mode for this.

> **Not tested in a Falcon tenant.** Confirm timeouts, the `get` size limit, stdout limits and your role permissions in your console before an incident. `runscript` and `put` are listed among the RTR *Admin* commands in CrowdStrike's PSFalcon documentation.

| Behaviour | Interactive / USB | RTR mode (`-RTR`, or auto-detected) |
|---|---|---|
| Output folder | `<script>\Output\<HOST>_<ts>` | `C:\Windows\Temp\WinForensics\<HOST>_<ts>` |
| Progress bar / colours | yes | off (`$ProgressPreference = SilentlyContinue`) |
| Zip | only with `-Zip` | always (`<HOST>_<ts>.zip`, excludes `memory\` and `state\`), unless `-NoZip` |
| stdout | coloured summary | compact summary (~10 lines) + zip path + SHA256 |
| Tools folder | `<script>\tools` | `C:\Windows\Temp\WinForensics\tools` (or `-ToolsPath`) |

Auto-detection: if the process runs as `S-1-5-18` (SYSTEM) and `[Environment]::UserInteractive` is false, RTR mode is enabled. Pass `-RTR` explicitly anyway to be sure.

The full parameter list is in the KB (section 5) and `README.md`. Everything after `-CommandLine=` is passed to those parameters. Lists are comma-separated; omit spaces in RTR (`SystemInfo,Processes`). Keep `-Timeout` below the API/console wait (for example 540–550 s vs 600 s) so you still get the output. Official command wait range: 1–600 s (PSFalcon docs).

`-Modules` overrides `-Stage`. Memory runs only with `-Stage All`, `Memory` or `Stage1`. `Stage3` turns the timeline on. Resume skips any collector that already has `state\<Module>.xml`, including `Error` — retry a failure with `-Resume -Modules EventLogs`.

## 1. Build and upload the single-file script (once)

```powershell
# On an analysis machine, from the WinForensics folder.
# Writes rtr\Invoke-WinForensics-RTR.ps1 (all modules inlined, UTF-8 BOM, parse-checked).
powershell -ExecutionPolicy Bypass -File .\build\Build-RTRScript.ps1
# Optional: powershell -ExecutionPolicy Bypass -File .\build\Build-RTRScript.ps1 -OutFile D:\tmp\WF.ps1
```

Falcon console → *Host setup and management → Response scripts and files* → **Custom scripts** → Create: name it `WinForensics`, shell type PowerShell, paste or upload `rtr\Invoke-WinForensics-RTR.ps1`. Rebuild and re-upload whenever modules change.

Optional Put files:

- `winpmem_mini_x64_rc2.exe` from https://github.com/Velocidex/WinPmem/releases (memory capture)
- `sqlite3.exe` from the official sqlite-tools build (https://www.sqlite.org/download.html) so Stage3 can parse browser history on-host

## 2. Staged collection (recommended)

| Stage | Collectors |
|---|---|
| `Memory` | RAM image via external tool (and optional procdump) — run first |
| `Stage1` (volatile) | SystemInfo, Processes, Network, Users, Shares, Defender, Firewall, BitLocker |
| `Stage2` (persistence) | RegistryPersistence, Services, ScheduledTasks, StartupFolders, WMIPersistence, Drivers, Applications, USBHistory |
| `Stage3` (logs/artifacts) | EventLogs, Prefetch, RecentFiles, PSHistory, Browsers + timeline |

`Stage2` / `Stage3` automatically reuse the newest `<HOST>_*` case folder from the last 12 hours; `-Resume` forces reuse of the newest one, `-ResumeFolder <path>` picks one explicitly. After each stage the report, timeline, manifest and zip are rebuilt from **all** completed collectors, so the **last** zip holds everything so far.

```
runscript -CloudFile="WinForensics" -CommandLine="-Stage Stage1" -Timeout=540
```

```
runscript -CloudFile="WinForensics" -CommandLine="-Stage Stage2 -LoadUserHives" -Timeout=540
```

```
# Optional: put sqlite3.exe before Stage3 so history/downloads can be parsed on-host.
# Without it, raw DBs are copied to browsers\raw\ (may contain secrets).
mkdir C:\Windows\Temp\WinForensics
mkdir C:\Windows\Temp\WinForensics\tools
cd C:\Windows\Temp\WinForensics\tools
put sqlite3.exe
```

```
runscript -CloudFile="WinForensics" -CommandLine="-Stage Stage3 -LoadUserHives" -Timeout=540
```

```
get "C:\Windows\Temp\WinForensics\<HOST>_<ts>.zip"
```

If a stage times out:

```
runscript -CloudFile="WinForensics" -CommandLine="-Stage Stage3 -Resume -LoadUserHives" -Timeout=540
```

```
runscript -CloudFile="WinForensics" -CommandLine="-Resume -Modules EventLogs" -Timeout=540
```

```
runscript -CloudFile="WinForensics" -CommandLine="-Resume -Modules Browsers" -Timeout=540
```

```
# Faster Stage3: no hashing, 1 day of events, 500 browser history rows/profile.
runscript -CloudFile="WinForensics" -CommandLine="-Stage Stage3 -Quick -LoadUserHives" -Timeout=540
```

```
# Poll the case.
cat "C:\Windows\Temp\WinForensics\<HOST>_<ts>\status.txt"
cat "C:\Windows\Temp\WinForensics\<HOST>_<ts>\summary.txt"
cat "C:\Windows\Temp\WinForensics\<HOST>_<ts>\collection.log"
```

`-Quick`, `-SkipBrowserHistory` or `-NoBrowserData` also cut Stage3 runtime. IE/legacy Edge `WebCacheV01.dat` is always raw-copied when history is collected (SYSTEM can use `esentutl /y /vss`); it is not parsed on-host and can be large — consider disk space before `get` of the results zip.

A narrow one-shot collection:

```
runscript -CloudFile="WinForensics" -CommandLine="-Quick -Timeline" -Timeout=540
runscript -CloudFile="WinForensics" -CommandLine="-Modules Processes,Network -RTR" -Timeout=300
```

## 3. Detached mode (no timeout pressure — unverified)

```
runscript -CloudFile="WinForensics" -CommandLine="-Detach -Timeline -LoadUserHives" -Timeout=60
```

```
cat "C:\Windows\Temp\WinForensics\<HOST>_<ts>\status.txt"
# QUEUED / RUNNING ... / DONE <time> zip=<path>
cat "C:\Windows\Temp\WinForensics\<HOST>_<ts>\summary.txt"
get "C:\Windows\Temp\WinForensics\<HOST>_<ts>.zip"
```

`-Detach` saves a copy of the script to `C:\Windows\Temp\WinForensics\WinForensics-RTR-run.ps1`, starts it as a hidden `powershell.exe` child and returns right away. **Not verified:** whether every sensor version lets a child process keep running after `runscript` returns. If `status.txt` stays `RUNNING` with no progress in `collection.log`, use the staged method.

## 4. Memory capture over RTR

```
mkdir C:\Windows\Temp\WinForensics
mkdir C:\Windows\Temp\WinForensics\tools
cd C:\Windows\Temp\WinForensics\tools
put winpmem_mini_x64_rc2.exe
```

```
runscript -CloudFile="WinForensics" -CommandLine="-Stage Memory -Detach" -Timeout=60
cat "C:\Windows\Temp\WinForensics\<HOST>_<ts>\status.txt"
```

```
# Without -Detach, only if RAM is small enough to dump and hash within the timeout.
runscript -CloudFile="WinForensics" -CommandLine="-Stage Memory" -Timeout=600
```

```
# The memory image is not in the zip. Retrieve it separately.
get "C:\Windows\Temp\WinForensics\<HOST>_<ts>\memory\<HOST>_mem.raw"
```

Use `-ToolsPath <dir>` if you put the tool elsewhere.

- Checks free space on the output volume ≥ 1.1 × RAM first; skips otherwise. Image: `<case>\memory\<HOST>_mem.raw`, SHA256 in `data\MemoryCapture_Acquisition.csv`, the summary and `collection.log`, with tool path/version/hash. Tool stdout/stderr go to `memory\tool_*.txt`.
- **Size limit:** `get` is reported to be limited to **4 GB** (CrowdStrike staff on r/crowdstrike, 2021, and the UAC project's RTR guide). This has not been checked against CrowdStrike's own documentation (it requires a login). Most Windows 11 machines have more than 4 GB of RAM, so plan to copy to a network share / evidence store or split the file instead of using `get`. The summary warns when the image is larger than about 4 GB.
- `get` files are delivered as a password-protected 7z (password `infected`) per the PSFalcon docs.
- `-ProcessDumps <name|PID,...>` works only with Sysinternals `procdump.exe` / `procdump64.exe` put into the tools folder. Dumping `lsass` will very likely alert the EDR itself — coordinate first. Falcon also has built-in `memdump` / `xmemdump` RTR commands.

## 5. User-context data under SYSTEM

As SYSTEM, `HKCU` is SYSTEM's own hive, so the collectors enumerate users explicitly:

- **Logged-on users:** read through `HKU\<SID>` (always).
- **Logged-off users (`-LoadUserHives`, opt-in):** each user's `NTUSER.DAT` (plus `.LOG1` / `.LOG2`) is **copied** to `C:\Windows\Temp\WF_hivework`, the **copy** is loaded with `reg load HKU\WF_<sid>`, and unloaded and deleted at the end of the run (in a `finally` block). The original hive file is only read. It does briefly add a key under HKU and runs `reg.exe` (shows up in process telemetry). `-Cleanup` unloads any leftover `HKU\WF_*`.
- Per-user data covered: Run/RunOnce/Policies Run, `Windows\Load|Run`, user Winlogon Shell, RunMRU, TypedPaths, per-user Uninstall entries, proxy settings, **default browser and browser policy keys** (with `-LoadUserHives` for logged-off users). Per-profile files (PowerShell PSReadLine history, Recent LNKs, Downloads/Desktop, Startup folders, **browser profiles under AppData**) are read straight from `C:\Users\*`.

## 6. Retrieve, verify, clean up

```
get "C:\Windows\Temp\WinForensics\<HOST>_<ts>.zip"
cat "C:\Windows\Temp\WinForensics\<HOST>_<ts>\summary.txt"
```

On the analysis machine, extract the 7z (password `infected` if that is how `get` delivered it), then verify the zip hash from `summary.txt` and the case `manifest_sha256.txt` (KB section 12). Do **not** clean up until those hashes match.

```
runscript -CloudFile="WinForensics" -CommandLine="-Cleanup" -Timeout=120
```

This unloads leftover `HKU\WF_*` hives and deletes `C:\Windows\Temp\WF_hivework` and the output root, **but only if its path ends in `\WinForensics`**. That covers case folders, zips, the tools folder (winpmem) and the detached copy of the script. Any other path is refused. Single files can also be removed manually with RTR `rm "<path>"`.

## Output size / timeouts — what is and is not verified

- **Verified (CrowdStrike PSFalcon docs):** command wait timeout range is 1–600 s. The PSFalcon author recommends setting the script `-Timeout` a bit lower than the API timeout (for example 550 vs 600) and running long jobs as a separate process.
- **Third-party only (not checked in official docs):** sessions time out after about 10 minutes idle (UAC docs), and the `get` limit is 4 GB.
- **Unknown:** the stdout size limit for `runscript`. WinForensics keeps stdout to about 10 short lines; the full summary is in `summary.txt`.
- **Unverified on real sensors:** whether a `-Detach` child keeps running after `runscript` returns.
