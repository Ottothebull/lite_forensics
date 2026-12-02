# MacForensics with CrowdStrike Falcon RTR (macOS) – UNVERIFIED

> Not tested in a Falcon tenant. Command syntax follows the documented RTR `runscript` / `put` / `get` workflow. Confirm the limits (script timeout, `get` size limit, output size) and your role permissions in your console before relying on them.

The full parameter list is in the KB (section 5) and `README.md`. Windows-style spellings (`-Stage Stage1`, `-Quick`) are accepted if that matches your runbook.

## 1. Build and upload (once)

```bash
# From the MacForensics folder. Writes rtr/macforensics-rtr.sh (all libs + modules inlined, bash 3.2).
# The build script prints the SHA256. Rebuild and re-upload whenever modules change.
./build/build-rtr.sh
```

In Falcon: *Response scripts and files* → **Custom scripts** → new script, platform **Mac**, language **Bash** (or *Shell*). Paste or upload `rtr/macforensics-rtr.sh`, name it `MacForensics`.

## 2. How RTR mode behaves

- RTR runs scripts as **root** with no TTY and no `SUDO_USER`, so RTR mode turns on automatically (`--rtr` forces it; `--no-rtr` disables it).
- Output goes to `/tmp/MacForensics/<HOST>_<yyyymmdd_HHMMSS>/`, then an archive (`.zip` via `zip` / `ditto`, else `.tar.gz`) plus `.sha256`.
- stdout is a compact summary (collector status, High findings, archive path + hash). There is no progress bar.
- The Falcon sensor normally holds **Full Disk Access**, so TCC-protected data (Safari, TCC.db, KnowledgeC) should be readable. The report header shows `Full Disk Access: yes/no`.
- If `/tmp/MacForensics` already exists as a **symlink** or is **owned by another user**, the run refuses to start. Inspect or remove it, or use `--output`.
- `--modules` overrides `--stage`. `Stage3` turns the timeline on. Later stages do **not** auto-resume — always pass `--resume` (or `--resume-folder`) from Stage2 onwards. Failed collectors are retried on resume; successful ones are skipped.

| Stage | Collectors |
|---|---|
| `Memory` | MemoryCapture (volatile state; optional Intel image with `--capture-memory`) |
| `Stage1` (volatile) | Processes, Network, Users, SystemInfo |
| `Stage2` (persistence / config) | Persistence, Extensions, Profiles, TCC, Applications, Firewall, Sharing, Devices |
| `Stage3` (logs / artifacts) | UnifiedLogs, InstallHistory, Quarantine, ShellHistory, RecentFiles, Browsers + timeline |

Keep `-Timeout` a little below the console wait (for example 540 s versus 600 s). The report, manifest and archive are rebuilt after each stage, so the **last** archive holds everything so far.

## 3. Staged collection (recommended)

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
# If Stage3 may time out, shorten logs and cap browser history, then retrieve the archive.
runscript -CloudFile="MacForensics" -CommandLine="--stage Stage3 --resume --quick" -Timeout=540
get /tmp/MacForensics/<HOST>_<ts>.zip
```

UnifiedLogs is the slowest part (13 `log show` queries). If a stage times out:

```
runscript -CloudFile="MacForensics" -CommandLine="--stage Stage3 --resume" -Timeout=540
```

```
runscript -CloudFile="MacForensics" -CommandLine="--resume --modules UnifiedLogs --log-days 2" -Timeout=540
```

```
runscript -CloudFile="MacForensics" -CommandLine="--resume --modules Browsers" -Timeout=540
```

```
# Poll status from a live-response prompt.
runscript -Raw=```cat /tmp/MacForensics/*/status.txt```
runscript -Raw=```ls -la /tmp/MacForensics```
runscript -Raw=```cat /tmp/MacForensics/<HOST>_<ts>/summary.txt```
```

## 4. Detached mode (unverified)

```
runscript -CloudFile="MacForensics" -CommandLine="--detach --timeline" -Timeout=30
runscript -Raw=```cat /tmp/MacForensics/*/status.txt```
runscript -Raw=```ls -la /tmp/MacForensics```
```

`--detach` relaunches the script with `nohup` in the background (RTR mode) and returns at once. Console output goes to `/tmp/MacForensics/detached_console.txt`. Whether the sensor allows a child process to outlive the `runscript` session is **unverified**. If `status.txt` stays `RUNNING` and `collection.log` stops growing, use the staged method.

## 5. Memory over RTR

`put` an approved tool into `/tmp/MacForensics/tools/` (Intel only):

```
# After put, for example tools/osxpmem or tools/memcapture (see tools/README.txt).
runscript -CloudFile="MacForensics" -CommandLine="--stage Memory --capture-memory" -Timeout=600
```

On Apple Silicon this records `NotPossible` in `MemoryCapture_Acquisition.csv` and collects volatile data only. A RAM image is usually far too large for `get`, so plan another transfer path. osxpmem generally fails on macOS 11+ with SIP enabled.

## 6. Retrieve, verify, clean up

```
get /tmp/MacForensics/<HOST>_<ts>.zip
runscript -Raw=```cat /tmp/MacForensics/<HOST>_<ts>.zip.sha256```
```

On the analysis machine, verify the sidecar hash and then `shasum -a 256 -c manifest_sha256.txt` inside the case folder (KB section 12). Do **not** clean up until those hashes match.

```
runscript -CloudFile="MacForensics" -CommandLine="--cleanup" -Timeout=60
```

`--cleanup` deletes `/tmp/MacForensics` only when it resolves to exactly `/tmp/MacForensics` or `/private/tmp/MacForensics` and is not a symlink. Check the `get` file-size limit in your tenant. If the archive is too large, re-run with `--quick`, `--skip-browser-history` or `--skip-logs`, or retrieve `report.html` and `data/` separately.
