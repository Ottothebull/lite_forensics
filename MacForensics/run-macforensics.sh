#!/bin/bash
# MacForensics - read-only live triage collector for macOS (13 Ventura - 15 Sequoia, Apple Silicon + Intel)
# Usage: sudo ./run-macforensics.sh [options]      (see --help)
# Compatible with the default macOS /bin/bash 3.2. No third-party dependencies.
# shellcheck disable=SC2034
MF_VERSION="1.0.0"
MF_DATE="2026-11-30"

case "$0" in */*) SCRIPT_DIR=$(cd "$(dirname "$0")" 2>/dev/null && pwd) ;; *) SCRIPT_DIR=$(pwd) ;; esac
[ -n "$SCRIPT_DIR" ] || SCRIPT_DIR=$(pwd)

#@@INCLUDE_BEGIN
for _f in "$SCRIPT_DIR"/lib/*.sh "$SCRIPT_DIR"/modules/*.sh; do
  # shellcheck disable=SC1090
  . "$_f" || { echo "Failed to load $_f" >&2; exit 2; }
done
#@@INCLUDE_END

STAGE_MEMORY="MemoryCapture"
STAGE1="Processes Network Users SystemInfo"
STAGE2="Persistence Extensions Profiles TCC Applications Firewall Sharing Devices"
STAGE3="UnifiedLogs InstallHistory Quarantine ShellHistory RecentFiles Browsers"
ALL_MODULES="$STAGE_MEMORY $STAGE1 $STAGE2 $STAGE3"

usage() {
cat <<'USAGE'
MacForensics - read-only live triage for one Mac

  sudo ./run-macforensics.sh [options]

Options (also accepted Windows-style, e.g. -Quick, -Stage Stage1, -BrowserDays=7):
  --output DIR            Base output folder (default: <script dir>/Output; RTR: /tmp/MacForensics)
  --modules A,B,...       Run only these collectors (overrides --stage)
  --stage S               All (default) | Memory | Stage1 (volatile) | Stage2 (persistence) | Stage3 (logs, artifacts, browsers, timeline)
  --resume                Reuse the newest case folder; skip collectors already done
  --resume-folder DIR     Reuse a given case folder
  --quick                 No codesign/hash/spctl checks, fewer log entries (1 day / 200 per query), browser cap 500/profile
  --timeline              Build merged timeline.csv + Timeline section in report.html
  --skip-logs             Skip the UnifiedLogs collector
  --log-days N            Unified log look-back in days (default 7; quick 1)
  --no-browser-data       Skip the Browsers collector
  --skip-browser-history  Browser inventory/extensions/settings only (no history/downloads/cookies/logins)
  --browser-days N        Browser history/downloads look-back (default 30)
  --browser-raw-copy      Also keep raw copies of browser DBs in browsers/raw (SENSITIVE)
  --capture-memory        Try full RAM capture with a user-supplied tool in tools/ (Intel only; see docs)
  --tools DIR             Tools folder (default <script dir>/tools; RTR /tmp/MacForensics/tools)
  --rtr                   CrowdStrike Falcon RTR mode (auto when root + no TTY): no progress, /tmp/MacForensics, archive, compact summary
  --no-archive            Do not create the .zip/.tar.gz
  --archive-format F      zip (default; zip or ditto) | tar (tar.gz)
  --detach                Relaunch in the background and return immediately (poll status.txt)
  --cleanup               Delete /tmp/MacForensics (only that exact path) and exit
  --version | --help
USAGE
}

# ---------------------------------------------------------------- arguments
OPT_OUTPUT=""; OPT_MODULES=""; OPT_STAGE="All"; OPT_RESUME=0; OPT_RESUME_FOLDER=""; QUICK=0; OPT_TIMELINE=0
OPT_SKIP_LOGS=0; LOG_DAYS=""; OPT_NO_BROWSER=0; OPT_SKIP_BHIST=0; BROWSER_DAYS=30; OPT_BRAW=0; OPT_CAPMEM=0
OPT_TOOLS=""; RTR=""; OPT_NO_ARCHIVE=0; OPT_ARCHIVE_FMT="zip"; OPT_DETACH=0; OPT_CLEANUP=0
ORIG_ARGS=("$@")
need_val() { if [ -z "$2" ]; then echo "Missing value for $1" >&2; exit 2; fi; }
while [ $# -gt 0 ]; do
  a="$1"; v=""; hasv=0
  case "$a" in *=*) v="${a#*=}"; a="${a%%=*}"; hasv=1 ;; esac
  k=$(lower "$a"); k="${k#--}"; k="${k#-}"; k=$(printf '%s' "$k" | tr -d '_-')
  if [ $hasv = 0 ]; then
    case "$k" in output|outputpath|modules|stage|resumefolder|logdays|browserdays|tools|toolspath|archiveformat) v="$2"; need_val "$1" "$v"; shift ;; esac
  fi
  case "$k" in
    output|outputpath) OPT_OUTPUT="$v" ;;
    modules) OPT_MODULES=$(printf '%s' "$v" | tr ',;' '  ') ;;
    stage) OPT_STAGE="$v" ;;
    resume) OPT_RESUME=1 ;;
    resumefolder) OPT_RESUME=1; OPT_RESUME_FOLDER="$v" ;;
    quick) QUICK=1 ;;
    timeline) OPT_TIMELINE=1 ;;
    skiplogs|skipeventlogs) OPT_SKIP_LOGS=1 ;;
    logdays) LOG_DAYS="$v" ;;
    nobrowserdata) OPT_NO_BROWSER=1 ;;
    skipbrowserhistory) OPT_SKIP_BHIST=1 ;;
    browserdays) BROWSER_DAYS="$v" ;;
    browserrawcopy) OPT_BRAW=1 ;;
    capturememory) OPT_CAPMEM=1 ;;
    tools|toolspath) OPT_TOOLS="$v" ;;
    rtr) RTR=1 ;;
    nortr) RTR=0 ;;
    noarchive|nozip) OPT_NO_ARCHIVE=1 ;;
    zip|archive) OPT_NO_ARCHIVE=0 ;;
    archiveformat) OPT_ARCHIVE_FMT=$(lower "$v") ;;
    detach) OPT_DETACH=1 ;;
    cleanup) OPT_CLEANUP=1 ;;
    version) echo "MacForensics $MF_VERSION ($MF_DATE)"; exit 0 ;;
    help|h|\?) usage; exit 0 ;;
    *) echo "Unknown option: $1 (see --help)" >&2; exit 2 ;;
  esac
  shift
done
case "$BROWSER_DAYS" in ''|*[!0-9]*) echo "--browser-days must be a number" >&2; exit 2 ;; esac
case "$LOG_DAYS" in *[!0-9]*) echo "--log-days must be a number" >&2; exit 2 ;; esac

# ---------------------------------------------------------------- environment
[ "$(uname -s)" = Darwin ] && IS_MAC=1 || IS_MAC=0
[ "$(id -u)" = 0 ] && IS_ROOT=1 || IS_ROOT=0
IS_ROOT_TXT=$([ $IS_ROOT = 1 ] && echo yes || echo no)
if [ -z "$RTR" ]; then
  if [ $IS_ROOT = 1 ] && [ ! -t 0 ] && [ ! -t 1 ] && [ -z "$SUDO_USER" ]; then RTR=1; else RTR=0; fi
fi
RTR_BASE="/tmp/MacForensics"
export PATH="/usr/bin:/bin:/usr/sbin:/sbin:/usr/libexec:$PATH"
[ -n "$MF_TEST_PATH" ] && PATH="$MF_TEST_PATH:$PATH"   # test hook only (e.g. a macOS-compatible awk on Linux)
umask 077

if [ $OPT_CLEANUP = 1 ]; then
  t="$RTR_BASE"
  if [ -d "$t" ] && [ ! -L "$t" ]; then
    rp=$(cd "$t" && pwd -P)
    case "$rp" in /tmp/MacForensics|/private/tmp/MacForensics) rm -rf "$rp" && echo "Removed $rp" ;; *) echo "Refusing to delete unexpected path: $rp" >&2; exit 3 ;; esac
  else echo "Nothing to clean ($t not present or is a symlink)"; fi
  exit 0
fi

if [ $OPT_DETACH = 1 ]; then
  new=(); for x in "${ORIG_ARGS[@]}"; do case "$(lower "$x")" in --detach|-detach) ;; *) new[${#new[@]}]="$x" ;; esac; done
  mkdir -p "$RTR_BASE" 2>/dev/null
  if [ ${#new[@]} -gt 0 ]; then nohup /bin/bash "$0" "${new[@]}" --rtr >"$RTR_BASE/detached_console.txt" 2>&1 </dev/null &
  else nohup /bin/bash "$0" --rtr >"$RTR_BASE/detached_console.txt" 2>&1 </dev/null & fi
  echo "MacForensics detached (pid $!). Poll: cat $RTR_BASE/*/status.txt ; console: $RTR_BASE/detached_console.txt"
  exit 0
fi

[ "$QUICK" = 1 ] && HIST_CAP=500 || HIST_CAP=5000
[ -n "$LOG_DAYS" ] || { [ "$QUICK" = 1 ] && LOG_DAYS=1 || LOG_DAYS=7; }
[ "$QUICK" = 1 ] && LOG_CAP=200 || LOG_CAP=2000

HOSTNAME_S=$(hostname -s 2>/dev/null || hostname); HOSTNAME_S=$(printf '%s' "$HOSTNAME_S" | tr -c 'A-Za-z0-9._-' '_')
if [ $IS_MAC = 1 ]; then OS_DESC="macOS $(sw_vers -productVersion 2>/dev/null) ($(sw_vers -buildVersion 2>/dev/null)) $(uname -m)"; else OS_DESC="$(uname -sr) $(uname -m) (NOT macOS - test mode)"; fi

# python3: optional. On macOS /usr/bin/python3 is a stub that pops up a Command Line Tools installer - only use it if CLT/Xcode exist.
PY=""
for c in /opt/homebrew/bin/python3 /usr/local/bin/python3 /usr/bin/python3 python3; do
  p=$(command -v "$c" 2>/dev/null) || continue
  if [ $IS_MAC = 1 ] && [ "$p" = /usr/bin/python3 ]; then xcode-select -p >/dev/null 2>&1 || continue; [ -d "$(xcode-select -p 2>/dev/null)" ] || continue; fi
  if with_timeout 10 "$p" -c 'import csv,json,plistlib' >/dev/null 2>&1; then PY="$p"; break; fi
done
[ "${MF_NO_PYTHON:-0}" = 1 ] && PY=""
SQLITE=$(command -v sqlite3 2>/dev/null)

if [ -n "$OPT_TOOLS" ]; then TOOLS_DIR="$OPT_TOOLS"; elif [ "$RTR" = 1 ]; then TOOLS_DIR="$RTR_BASE/tools"; else TOOLS_DIR="$SCRIPT_DIR/tools"; fi

# ---------------------------------------------------------------- module selection
case "$(lower "$OPT_STAGE")" in
  all) SEL="$ALL_MODULES" ;; memory) SEL="$STAGE_MEMORY" ;; stage1) SEL="$STAGE1" ;; stage2) SEL="$STAGE2" ;; stage3) SEL="$STAGE3" ;;
  *) echo "Invalid --stage $OPT_STAGE" >&2; exit 2 ;;
esac
if [ -n "$OPT_MODULES" ]; then
  SEL=""
  for m in $OPT_MODULES; do ok=0
    for a in $ALL_MODULES; do [ "$(lower "$a")" = "$(lower "$m")" ] && { SEL="$SEL $a"; ok=1; }; done
    [ $ok = 1 ] || { echo "Unknown module: $m. Valid: $ALL_MODULES" >&2; exit 2; }
  done
fi
RUN=""
for m in $SEL; do
  [ "$m" = UnifiedLogs ] && [ $OPT_SKIP_LOGS = 1 ] && continue
  [ "$m" = Browsers ] && [ $OPT_NO_BROWSER = 1 ] && continue
  RUN="$RUN $m"
done
case "$(lower "$OPT_STAGE")" in stage3) OPT_TIMELINE=1 ;; esac

# ---------------------------------------------------------------- case folder
if [ -n "$OPT_OUTPUT" ]; then BASE="$OPT_OUTPUT"; elif [ "$RTR" = 1 ]; then BASE="$RTR_BASE"; else BASE="$SCRIPT_DIR/Output"; fi
if [ "$BASE" = "$RTR_BASE" ] && [ -e "$RTR_BASE" ]; then   # refuse a pre-planted symlink / foreign-owned work folder in /tmp
  if [ -L "$RTR_BASE" ] || { [ $IS_MAC = 1 ] && [ "$(stat -f %u "$RTR_BASE")" != "$(id -u)" ]; } || { [ $IS_MAC = 0 ] && [ "$(stat -c %u "$RTR_BASE")" != "$(id -u)" ]; }; then
    echo "Refusing to use $RTR_BASE: it is a symlink or owned by another user. Inspect/remove it, or use --output." >&2; exit 4
  fi
fi
if [ $OPT_RESUME = 1 ]; then
  if [ -n "$OPT_RESUME_FOLDER" ]; then CASE="$OPT_RESUME_FOLDER"
  else CASE=$(ls -1dt "$BASE"/"${HOSTNAME_S}"_* 2>/dev/null | while read -r d; do [ -d "$d/state" ] && { echo "$d"; break; }; done); fi
  [ -n "$CASE" ] && [ -d "$CASE" ] || { echo "No case folder to resume (base: $BASE); starting a new one." >&2; CASE=""; OPT_RESUME=0; }
fi
[ -n "$CASE" ] || CASE="$BASE/${HOSTNAME_S}_$(date '+%Y%m%d_%H%M%S')"
DATA="$CASE/data"; STATE="$CASE/state"; LOG="$CASE/collection.log"
if ! mkdir -p "$DATA" "$STATE/findings" "$STATE/timeline" "$STATE/permerr" "$STATE/status" "$STATE/tmp" "$CASE/raw" 2>/dev/null; then
  echo "Cannot create output folder $CASE (read-only media? use --output)" >&2; exit 4
fi
touch "$STATE/cs_cache.tsv"
echo "RUNNING $(date '+%Y-%m-%d %H:%M:%S %z')" > "$CASE/status.txt"
[ $OPT_TIMELINE = 1 ] && touch "$STATE/timeline_enabled"
[ -f "$STATE/timeline_enabled" ] && OPT_TIMELINE=1

log_msg INFO "MacForensics $MF_VERSION start; host=$HOSTNAME_S; $OS_DESC; user=$(id -un) uid=$(id -u) sudo_user=${SUDO_USER:-}; rtr=$RTR; args: ${ORIG_ARGS[*]}"
log_msg INFO "Start UTC: $(date -u '+%Y-%m-%d %H:%M:%S'); local: $(date '+%Y-%m-%d %H:%M:%S %z'); script dir: $SCRIPT_DIR; case: $CASE"
log_msg INFO "python3: ${PY:-none (awk fallback)}; sqlite3: ${SQLITE:-none}; tools: $TOOLS_DIR; modules: $RUN"
[ $IS_MAC = 1 ] || log_msg WARN "Not running on macOS - test mode, most collectors will record 'command not available'."
[ $IS_ROOT = 1 ] || log_msg WARN "Not running as root - run with sudo for complete results (other users, system logs, BTM, TCC, pf, profiles)."

# Full Disk Access probe (read 1 byte of the system TCC database; nothing is written)
HAS_FDA=0; FDA_TXT="no"
if [ $IS_MAC = 1 ]; then
  if head -c 1 "/Library/Application Support/com.apple.TCC/TCC.db" >/dev/null 2>&1; then HAS_FDA=1; FDA_TXT="yes"; fi
else HAS_FDA=1; FDA_TXT="n/a (test)"; fi
[ $HAS_FDA = 1 ] || log_msg WARN "Full Disk Access not detected - grant it to Terminal (System Settings > Privacy & Security > Full Disk Access) for Safari, TCC, KnowledgeC and other protected data."

# ---------------------------------------------------------------- run collectors
TOTAL=0; for m in $RUN; do TOTAL=$((TOTAL+1)); done
I=0
for m in $RUN; do
  I=$((I+1))
  if [ $OPT_RESUME = 1 ] && [ -f "$STATE/status/$m.csv" ] && ! grep -q '"Error"' "$STATE/status/$m.csv"; then
    log_msg INFO "[$m] already done - skipped (resume)"; continue
  fi
  progress "$I" "$TOTAL" "$m"
  rm -f "$DATA/${m}"_*.csv "$DATA/${m}"_*.json "$STATE/findings/$m.csv" "$STATE/timeline/$m.csv" "$STATE/permerr/$m.csv"
  t0=$(date +%s)
  log_msg INFO "[$m] start"
  ( CUR_MODULE="$m"; "collect_$m" ) > "$STATE/tmp/$m.out" 2>&1 &
  cpid=$!
  el=0; mt="${MODULE_TIMEOUT:-1500}"; [ "$m" = MemoryCapture ] && [ $OPT_CAPMEM = 1 ] && mt=11000
  while kill -0 "$cpid" 2>/dev/null; do
    sleep 1; el=$((el+1))
    if [ $el -ge "$mt" ]; then
      log_msg WARN "[$m] module timeout (${mt}s) - stopping it"; echo "module timeout" > "$STATE/tmp/$m.note"
      pkill -TERM -P "$cpid" 2>/dev/null; kill -TERM "$cpid" 2>/dev/null; break
    fi
  done
  wait "$cpid" 2>/dev/null; rc=$?
  secs=$(( $(date +%s) - t0 ))
  rows=0; for f in "$DATA/${m}"_*.csv; do [ -f "$f" ] && rows=$(( rows + $(wc -l < "$f") - 1 )); done
  if [ $rc -ne 0 ]; then st="Error"; note="exit code $rc; see collection.log"
  elif [ -s "$STATE/permerr/$m.csv" ]; then st="Partial"; note="$(wc -l < "$STATE/permerr/$m.csv" | tr -d ' ') permission error(s)"
  else st="OK"; note=""; fi
  [ -s "$STATE/tmp/$m.out" ] && { log_msg INFO "[$m] stderr/stdout:"; sed 's/^/    /' "$STATE/tmp/$m.out" | head -50 >> "$LOG"; }
  [ -f "$STATE/tmp/$m.note" ] && { note="$note${note:+; }$(cat "$STATE/tmp/$m.note")"; rm -f "$STATE/tmp/$m.note"; }
  csv_line "$m" "$st" "$secs" "$rows" "$note" > "$STATE/status/$m.csv"
  log_msg INFO "[$m] $st in ${secs}s, $rows rows $note"
done
progress "$TOTAL" "$TOTAL" "building report"

# ---------------------------------------------------------------- outputs
merge_state
for f in "$DATA"/*.csv "$CASE/collector_status.csv" "$CASE/timeline.csv"; do [ -f "$f" ] && csv_to_json "$f" "${f%.csv}.json"; done
build_report
NF=$(( $(wc -l < "$DATA/SuspiciousFindings.csv") - 1 ))
HI=$(grep -c '^"High"' "$DATA/SuspiciousFindings.csv"); ME=$(grep -c '^"Medium"' "$DATA/SuspiciousFindings.csv"); LO=$(grep -c '^"Low"' "$DATA/SuspiciousFindings.csv")
NPE=$(( $(wc -l < "$DATA/PermissionErrors.csv") - 1 ))
{
  echo "MacForensics $MF_VERSION - $HOSTNAME_S - $OS_DESC"
  echo "Finished: $(date '+%Y-%m-%d %H:%M:%S %z')  root=$IS_ROOT_TXT  FDA=$FDA_TXT"
  echo "Findings: $NF (High $HI / Medium $ME / Low $LO)  Permission errors: $NPE"
  echo "Collectors:"; awk "$AWK_CSV"'NR>1{parsecsv($0,f); printf "  %-15s %-8s %5ss %7s rows %s\n", f[1], f[2], f[3], f[4], f[5]}' "$CASE/collector_status.csv"
  echo "Top findings:"; awk "$AWK_CSV"'NR>1{parsecsv($0,f); if (f[1]=="High") print "  [High] " f[2] ": " f[3] " - " f[4]}' "$DATA/SuspiciousFindings.csv" | head -15
  echo "Case folder: $CASE"
} > "$CASE/summary.txt"
rm -rf "$STATE/tmp"; mkdir -p "$STATE/tmp"
write_manifest
echo "DONE $(date '+%Y-%m-%d %H:%M:%S %z')" > "$CASE/status.txt"
log_msg INFO "Done. Findings=$NF (H$HI/M$ME/L$LO)"

ARCHIVE=""
if [ $OPT_NO_ARCHIVE = 0 ]; then
  parent=$(dirname "$CASE"); name=$(basename "$CASE")
  if [ "$OPT_ARCHIVE_FMT" = zip ] && have zip; then
    ARCHIVE="$parent/$name.zip"; ( cd "$parent" && zip -qr "$name.zip" "$name" -x "$name/state/*" ) 2>>"$LOG" || ARCHIVE=""
  elif [ "$OPT_ARCHIVE_FMT" = zip ] && have ditto; then   # ditto cannot exclude state/ (harmless, small)
    ARCHIVE="$parent/$name.zip"; ( cd "$parent" && ditto -c -k --keepParent "$name" "$name.zip" ) 2>>"$LOG" || ARCHIVE=""
  fi
  if [ -z "$ARCHIVE" ]; then ARCHIVE="$parent/$name.tar.gz"; ( cd "$parent" && tar -czf "$name.tar.gz" --exclude "$name/state" "$name" ) 2>>"$LOG" || ARCHIVE=""; fi
  [ -n "$ARCHIVE" ] && { h=$(sha256_file "$ARCHIVE"); printf '%s  %s\n' "$h" "$(basename "$ARCHIVE")" > "$ARCHIVE.sha256"; }
fi
# hand the evidence back to the analyst who ran sudo (our own output only)
if [ -n "$SUDO_USER" ] && [ "$IS_ROOT" = 1 ]; then chown -R "$SUDO_USER" "$CASE" 2>/dev/null; [ -n "$ARCHIVE" ] && chown "$SUDO_USER" "$ARCHIVE" "$ARCHIVE.sha256" 2>/dev/null; fi
progress_clear
cat "$CASE/summary.txt"
[ -n "$ARCHIVE" ] && echo "Archive: $ARCHIVE (sha256 $(cut -d' ' -f1 "$ARCHIVE.sha256"))"
if [ "$RTR" = 1 ]; then echo "RTR: get \"${ARCHIVE:-$CASE/report.html}\"  then: runscript ... -CommandLine=\"--cleanup\""
else echo "Open: $CASE/report.html"; fi
exit 0
