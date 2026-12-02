#!/bin/bash
# MacForensics - read-only live triage collector for macOS (13 Ventura - 15 Sequoia, Apple Silicon + Intel)
# Usage: sudo ./run-macforensics.sh [options]      (see --help)
# Compatible with the default macOS /bin/bash 3.2. No third-party dependencies.
# shellcheck disable=SC2034
MF_VERSION="1.0.0"
MF_DATE="2026-11-30"

case "$0" in */*) SCRIPT_DIR=$(cd "$(dirname "$0")" 2>/dev/null && pwd) ;; *) SCRIPT_DIR=$(pwd) ;; esac
[ -n "$SCRIPT_DIR" ] || SCRIPT_DIR=$(pwd)

# ===== inlined libraries and modules (built 2026-11-30 19:00:06 UTC) =====
# ----- lib/common.sh -----
# MacForensics - shared helpers (bash 3.2 compatible: no associative arrays, no ${x,,}, no mapfile)
# shellcheck shell=bash
# shellcheck disable=SC2034

US=$(printf '\037')   # unit separator (sqlite field separator)
RSEP=$(printf '\036') # record separator (sqlite row separator)

# ---------------------------------------------------------------- logging
log_msg() { # level message...
  local lvl="$1"; shift
  [ -n "$LOG" ] && printf '%s [%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$lvl" "$*" >> "$LOG" 2>/dev/null
  case "$lvl" in
    WARN|ERROR) [ "$RTR" = 1 ] || { progress_clear; printf '[%s] %s\n' "$lvl" "$*" >&2; } ;;
  esac
  return 0
}
lower() { printf '%s' "$1" | tr '[:upper:]' '[:lower:]'; }
have() { command -v "$1" >/dev/null 2>&1; }

# ---------------------------------------------------------------- progress
PROG_ACTIVE=0
progress() { # n total label
  [ "$RTR" = 1 ] && return 0
  [ -t 2 ] || { printf '[%d/%d] %s\n' "$1" "$2" "$3" >&2; return 0; }
  local w=30 n="$1" t="$2" fill i bar=""
  [ "$t" -gt 0 ] || t=1
  fill=$(( n * w / t ))
  i=0; while [ $i -lt $w ]; do if [ $i -lt $fill ]; then bar="${bar}#"; else bar="${bar}."; fi; i=$((i+1)); done
  printf '\r\033[K[%s] %3d%% (%d/%d) %s' "$bar" $(( n * 100 / t )) "$n" "$t" "$3" >&2
  PROG_ACTIVE=1
}
progress_clear() { if [ "$PROG_ACTIVE" = 1 ] && [ -t 2 ]; then printf '\r\033[K' >&2; fi; PROG_ACTIVE=0; }

# ---------------------------------------------------------------- time
epoch_now() { date -u +%s; }
epoch_to_utc() { # epoch -> "YYYY-MM-DD HH:MM:SS" (UTC)
  local e="${1%%.*}"
  case "$e" in ''|*[!0-9-]*) return 0 ;; esac
  if [ "$IS_MAC" = 1 ]; then date -u -r "$e" '+%Y-%m-%d %H:%M:%S' 2>/dev/null
  else date -u -d "@$e" '+%Y-%m-%d %H:%M:%S' 2>/dev/null; fi
}
file_stat() { # path -> "mtime_epoch|birth_epoch|owner|size|mode"
  if [ "$IS_MAC" = 1 ]; then stat -f '%m|%B|%Su|%z|%Sp' "$1" 2>/dev/null
  else stat -c '%Y|%W|%U|%s|%A' "$1" 2>/dev/null; fi
}
file_mtime_utc() { local s; s=$(file_stat "$1"); epoch_to_utc "${s%%|*}"; }
file_birth_utc() { local s; s=$(file_stat "$1"); s="${s#*|}"; s="${s%%|*}"; [ "$s" = 0 ] || epoch_to_utc "$s"; }

# ---------------------------------------------------------------- timeout (no coreutils timeout on macOS)
with_timeout() { # secs cmd...
  local t="$1"; shift
  "$@" &
  local p=$!
  ( trap 'kill $s 2>/dev/null; exit 0' TERM; sleep "$t" & s=$!; wait $s; kill -TERM $p 2>/dev/null; sleep 2; kill -KILL $p 2>/dev/null ) >/dev/null 2>&1 &
  local w=$!
  wait $p; local rc=$?
  kill -TERM $w 2>/dev/null; wait $w 2>/dev/null
  return $rc
}

# ---------------------------------------------------------------- hashing
sha256_file() {
  if have shasum; then shasum -a 256 "$1" 2>/dev/null | awk '{print $1}'
  elif have sha256sum; then sha256sum "$1" 2>/dev/null | awk '{print $1}'
  else openssl dgst -sha256 "$1" 2>/dev/null | awk '{print $NF}'; fi
}

# ---------------------------------------------------------------- CSV datasets
csv_line() { # values... -> one quoted CSV line
  local out="" v first=1
  for v in "$@"; do
    v="${v//[[:cntrl:]]/ }"; v="${v//\"/\"\"}"
    if [ $first = 1 ]; then out="\"$v\""; first=0; else out="$out,\"$v\""; fi
  done
  printf '%s\n' "$out"
}
ds_file() { printf '%s/%s_%s.csv' "$DATA" "$CUR_MODULE" "$1"; }
ds_init() { local n="$1"; shift; csv_line "$@" > "$(ds_file "$n")"; }
ds_row()  { local n="$1"; shift; csv_line "$@" >> "$(ds_file "$n")"; }
ds_count() { local f; f=$(ds_file "$1"); [ -f "$f" ] && echo $(( $(wc -l < "$f") - 1 )) || echo 0; }

# Convert sqlite output (US/RSEP separated) to CSV lines, optionally prefixed by an already-quoted CSV fragment
rs2csv() { # [prefix_csv]
  awk -v RS="$RSEP" -v FS="$US" -v pre="$1" '
    { if ($0 == "" ) next; line = pre
      for (i = 1; i <= NF; i++) { s = $i; gsub(/[[:cntrl:]]/, " ", s); gsub(/"/, "\"\"", s)
        line = line (line == "" ? "" : ",") "\"" s "\"" }
      print line }'
}
sq() { # db sql  -> US/RSEP stream (db must be a COPY; originals are never opened)
  with_timeout "${SQL_TIMEOUT:-120}" "$SQLITE" -batch -noheader -separator "$US" -newline "$RSEP" "$1" "$2" 2>>"$STATE/sqlite_errors.txt"
}
sq_ds() { # dataset db sql [prefix values...]  -> append rows to dataset
  local n="$1" db="$2" sql="$3" pre=""; shift 3
  [ $# -gt 0 ] && pre=$(csv_line "$@")
  sq "$db" "$sql" | rs2csv "$pre" >> "$(ds_file "$n")"
}

# ---------------------------------------------------------------- findings, timeline, permission errors
finding() { # severity category item reason
  csv_line "$1" "$2" "$3" "$4" >> "$STATE/findings/$CUR_MODULE.csv"
}
tl_add() { # utc_ts source event description artifact
  [ "$OPT_TIMELINE" = 1 ] || return 0
  [ -n "$1" ] || return 0
  csv_line "$1" "$2" "$3" "$4" "$5" >> "$STATE/timeline/$CUR_MODULE.csv"
}
tl_from_ds() { # dataset tscol source event desc_cols artifact_col
  # columns are 1-based; desc_cols "3+4"; event "#5" = take from column 5; artifact "=text" = literal
  [ "$OPT_TIMELINE" = 1 ] || return 0
  local f; f=$(ds_file "$1"); [ -f "$f" ] || return 0
  awk -v tc="$2" -v src="$3" -v ev="$4" -v dc="$5" -v ac="$6" "$AWK_CSV"'
    function q(s){ gsub(/"/,"\"\"",s); return "\"" s "\"" }
    NR > 1 { n = parsecsv($0, f); if (f[tc] == "") next
      desc = ""; nd = split(dc, dd, "+")
      for (k = 1; k <= nd; k++) if (f[dd[k]] != "") desc = desc (desc == "" ? "" : " | ") f[dd[k]]
      art = (substr(ac,1,1) == "=") ? substr(ac,2) : f[ac]
      e = (substr(ev,1,1) == "#") ? f[substr(ev,2) + 0] : ev
      print q(f[tc]) "," q(src) "," q(e) "," q(desc) "," q(art) }' "$f" >> "$STATE/timeline/$CUR_MODULE.csv"
}
perm_err() { # target message
  csv_line "$CUR_MODULE" "$1" "$2" >> "$STATE/permerr/$CUR_MODULE.csv"
  log_msg WARN "[$CUR_MODULE] permission: $1 - $2"
}
is_perm_msg() { case "$1" in *"Operation not permitted"*|*"Permission denied"*|*"not permitted"*|*"requires root"*|*"must be run as root"*|*"authorization"*|*"Full Disk Access"*) return 0 ;; esac; return 1; }

# capture a command's stdout into raw/<Module>/<name>.txt; record permission errors; returns rc
capture() { # name timeout cmd...
  local name="$1" t="$2"; shift 2
  mkdir -p "$CASE/raw/$CUR_MODULE"
  local out="$CASE/raw/$CUR_MODULE/$name.txt" err="$STATE/tmp/err.$$.$RANDOM"
  if ! have "$1" && [ ! -x "$1" ]; then printf '(command not available: %s)\n' "$1" > "$out"; return 127; fi
  with_timeout "$t" "$@" > "$out" 2> "$err"; local rc=$?
  if [ -s "$err" ]; then
    local e; e=$(head -c 400 "$err" | tr '\n' ' ')
    if is_perm_msg "$e"; then perm_err "$*" "$e"; fi
    { echo; echo "--- stderr ---"; cat "$err"; } >> "$out"
  fi
  rm -f "$err"
  [ $rc -ge 124 ] && [ $rc -ne 127 ] && log_msg WARN "[$CUR_MODULE] '$name' ended with rc=$rc (timeout/killed?)"
  return $rc
}
raw_path() { printf '%s/raw/%s/%s.txt' "$CASE" "$CUR_MODULE" "$1"; }

# test readability of a protected file without writing anything; records a permission error
can_read() { # path [label]
  [ -e "$1" ] || return 1
  if [ -d "$1" ]; then ls "$1" >/dev/null 2>&1 && return 0
  else head -c 1 "$1" >/dev/null 2>&1 && return 0; fi
  perm_err "${2:-$1}" "not readable (Full Disk Access / root required?)"
  return 1
}

# copy a (possibly locked / TCC-protected) file and its -wal/-shm siblings into a temp dir; echo the copy path
copy_db() { # src destdir
  local src="$1" d="$2" b
  mkdir -p "$d"; b=$(basename "$src")
  if ! cp -p "$src" "$d/$b" 2>/dev/null; then perm_err "$src" "copy failed (Full Disk Access / root required?)"; return 1; fi
  [ -f "$src-wal" ] && cp -p "$src-wal" "$d/$b-wal" 2>/dev/null
  [ -f "$src-shm" ] && cp -p "$src-shm" "$d/$b-shm" 2>/dev/null
  [ -f "$src-journal" ] && cp -p "$src-journal" "$d/$b-journal" 2>/dev/null
  printf '%s/%s\n' "$d" "$b"
}

# ---------------------------------------------------------------- plist helpers (plutil on macOS, python3 fallback)
plist_raw() { # file keypath -> scalar value (arrays print element count)
  if have plutil; then plutil -extract "$2" raw -o - "$1" 2>/dev/null
  elif [ -n "$PY" ]; then "$PY" - "$1" "$2" <<'PYEOF' 2>/dev/null
import sys, plistlib, json
p, kp = sys.argv[1], sys.argv[2]
try:
    with open(p, 'rb') as fh: d = plistlib.load(fh)
except Exception:
    with open(p, 'rb') as fh: d = json.load(fh)
for k in kp.split('.'):
    d = d[int(k)] if isinstance(d, list) else d[k]
if isinstance(d, bool): print('true' if d else 'false')
elif isinstance(d, (list, dict)): print(len(d))
else: print(d)
PYEOF
  fi
}
plist_json() { # file keypath -> compact one-line text of any value
  if have plutil; then plutil -extract "$2" json -o - "$1" 2>/dev/null | sed 's#\\/#/#g'
  elif [ -n "$PY" ]; then "$PY" - "$1" "$2" <<'PYEOF' 2>/dev/null
import sys, plistlib, json
p, kp = sys.argv[1], sys.argv[2]
try:
    with open(p, 'rb') as fh: d = plistlib.load(fh)
except Exception:
    with open(p, 'rb') as fh: d = json.load(fh)
for k in kp.split('.'):
    d = d[int(k)] if isinstance(d, list) else d[k]
print(json.dumps(d, default=str, separators=(',', ':')))
PYEOF
  fi
}
plist_xml() { # file -> XML plist on stdout (binary plists converted, original untouched)
  if have plutil; then plutil -convert xml1 -o - "$1" 2>/dev/null
  elif [ -n "$PY" ]; then "$PY" -c 'import sys,plistlib;d=plistlib.load(open(sys.argv[1],"rb"));sys.stdout.write(plistlib.dumps(d).decode())' "$1" 2>/dev/null
  else cat "$1"; fi
}
# array-of-dicts plist -> CSV rows (no header). Values of array type are joined with "; ".
plist_dicts_csv() { # file depth key1 key2 ...
  local f="$1" depth="$2"; shift 2
  local keys; keys=$(printf '%s\n' "$@" | tr '\n' '|')
  plist_xml "$f" | awk -v want="$keys" -v depth="$depth" '
    function q(s){ gsub(/[[:cntrl:]]/," ",s); gsub(/"/,"\"\"",s); return "\"" s "\"" }
    function un(s){ gsub(/&lt;/,"<",s); gsub(/&gt;/,">",s); gsub(/&quot;/,"\"",s); gsub(/&apos;/,"\047",s); gsub(/&amp;/,"\\&",s); return s }
    BEGIN { nk = split(want, K, "|"); d = 0 }
    { line = $0; sub(/^[ \t]+/, "", line) }
    line ~ /^<dict>/ { d++; if (d == depth) { for (i in V) delete V[i] } next }
    line ~ /^<dict\/>/ { next }
    line ~ /^<\/dict>/ { if (d == depth) { out = ""; for (i = 1; i < nk; i++) out = out (i > 1 ? "," : "") q(V[K[i]]); print out } d--; key = ""; next }
    line ~ /^<key>/ { if (d == depth) { key = line; sub(/^<key>/, "", key); sub(/<\/key>.*/, "", key); inarr = 0 } next }
    line ~ /^<array>/ { if (d == depth && key != "") inarr = 1; next }
    line ~ /^<\/array>/ { if (d == depth) { inarr = 0; key = "" } next }
    d == depth && key != "" && line ~ /^<(string|date|integer|real)>/ { v = line; sub(/^<[a-z]+>/, "", v); sub(/<\/[a-z]+>.*/, "", v); v = un(v)
        if (inarr) V[key] = V[key] (V[key] == "" ? "" : "; ") v; else { V[key] = v; key = "" } next }
    d == depth && key != "" && line ~ /^<(true|false)\/>/ { v = line; sub(/^</, "", v); sub(/\/>.*/, "", v); V[key] = v; if (!inarr) key = ""; next }
  '
}

# ---------------------------------------------------------------- code signing (cached per path)
codesign_info() { # path -> "status|authority|teamid"   status: signed|adhoc|unsigned|invalid|missing|skipped
  local p="$1" c
  [ -e "$p" ] || { echo "missing||"; return; }
  [ "$QUICK" = 1 ] && { echo "skipped||"; return; }
  have codesign || { echo "n/a||"; return; }
  c=$(grep -F -m1 "$p	" "$STATE/cs_cache.tsv" 2>/dev/null) && { printf '%s\n' "${c#*	}"; return; }
  local d auth team st
  d=$(with_timeout 30 codesign -dv --verbose=2 "$p" 2>&1)
  case "$d" in
    *"not signed at all"*) st=unsigned ;;
    *"Signature=adhoc"*) st=adhoc ;;
    *Authority=*) st=signed ;;
    *) st=unknown ;;
  esac
  auth=$(printf '%s\n' "$d" | sed -n 's/^Authority=//p' | head -1)
  team=$(printf '%s\n' "$d" | sed -n 's/^TeamIdentifier=//p' | head -1)
  if [ "$st" = signed ] || [ "$st" = adhoc ]; then with_timeout 60 codesign --verify "$p" >/dev/null 2>&1 || st="invalid"; fi
  printf '%s\t%s|%s|%s\n' "$p" "$st" "$auth" "$team" >> "$STATE/cs_cache.tsv"
  printf '%s|%s|%s\n' "$st" "$auth" "$team"
}
is_apple_path() { case "$1" in /System/*|/usr/bin/*|/usr/sbin/*|/usr/libexec/*|/bin/*|/sbin/*|/usr/lib/*|/Library/Apple/*) return 0 ;; esac; return 1; }
is_suspicious_path() { # user-writable / staging locations
  case "$1" in /tmp/*|/private/tmp/*|/var/tmp/*|/private/var/tmp/*|/Users/Shared/*|*/Library/Caches/*|/private/var/folders/*|/var/folders/*) return 0 ;; esac
  case "$1" in */.[!.]*/*|*/.[!.]*) return 0 ;; esac   # hidden path component
  return 1
}
SUSP_CMD_RE='(curl|wget)[^|;]*\| *(sudo +)?(ba|z|da)?sh( |$)|base64 (-d|-D|--decode)|osascript -e|python[0-9.]* -c .*(socket|base64|exec\(|urllib|pty\.spawn)|perl -e .*(socket|MIME::Base64|exec)|ruby -e .*(socket|exec)|(^|[ /;|&])(nc|ncat) -[a-z]*[el]|/dev/tcp/|(^|[ /;|&])(ba|z)?sh -i( |$)|mkfifo .*(nc|sh)|chmod \+x /(private/)?tmp/|xattr -[a-z]*d[a-z]* com\.apple\.quarantine|xattr -c |security (dump-keychain|find-generic-password .*-w|find-internet-password .*-w)|launchctl (load|bootstrap|submit) |csrutil disable|spctl --master-disable|spctl --global-disable|dscl \. -(create|append|passwd)|sqlite3 .*(Cookies|Login Data|TCC\.db)|screencapture -x|pbpaste \||defaults write .*LoginHook'
is_suspicious_cmd() { printf '%s' "$1" | grep -Eiq "$SUSP_CMD_RE"; }

# ---------------------------------------------------------------- users
# prints "user<TAB>home" for local users with a real home (uid>=500) plus root
list_user_homes() {
  if [ -n "$MF_USERS_ROOT" ]; then
    local d; for d in "$MF_USERS_ROOT"/*; do [ -d "$d" ] && printf '%s\t%s\n' "$(basename "$d")" "$d"; done; return
  fi
  if [ "$IS_MAC" = 1 ]; then
    dscl . -list /Users UniqueID 2>/dev/null | while read -r u id; do
      if [ "$id" -ge 500 ] 2>/dev/null || [ "$u" = root ]; then
        h=$(dscl . -read "/Users/$u" NFSHomeDirectory 2>/dev/null | sed -n 's/^NFSHomeDirectory: //p')
        [ -n "$h" ] && [ -d "$h" ] && [ "$h" != /var/empty ] && printf '%s\t%s\n' "$u" "$h"
      fi
    done
  else
    local d; for d in /home/* /root; do [ -d "$d" ] && printf '%s\t%s\n' "$(basename "$d")" "$d"; done
  fi
}
console_user() { if [ "$IS_MAC" = 1 ]; then stat -f %Su /dev/console 2>/dev/null; else id -un; fi; }

# ---------------------------------------------------------------- AWK snippets
# Shared CSV parser (handles quoted and unquoted fields; one record per line)
AWK_CSV='
function parsecsv(line, f,    n, s) {
  n = 0; for (s in f) delete f[s]
  while (1) {
    s = ""
    if (substr(line, 1, 1) == "\"") {
      if (match(line, /^"([^"]|"")*"/)) { s = substr(line, 2, RLENGTH - 2); gsub(/""/, "\"", s); line = substr(line, RLENGTH + 1) }
      else { s = substr(line, 2); line = "" }
    } else if (match(line, /^[^,]*/)) { s = substr(line, 1, RLENGTH); line = substr(line, RLENGTH + 1) }
    f[++n] = s
    if (substr(line, 1, 1) == ",") { line = substr(line, 2); if (line == "") { f[++n] = ""; break } } else break
  }
  return n
}
function hesc(s) { gsub(/&/, "\\&amp;", s); gsub(/</, "\\&lt;", s); gsub(/>/, "\\&gt;", s); gsub(/"/, "\\&quot;", s); gsub(/\047/, "\\&#39;", s); return s }
function jesc(s) { gsub(/\\/, "\\\\", s); gsub(/"/, "\\\"", s); gsub(/\t/, "\\t", s); gsub(/[[:cntrl:]]/, " ", s); return s }
'

# CSV -> JSON (python3 if usable, else awk)
csv_to_json() { # in.csv out.json
  if [ -n "$PY" ]; then
    "$PY" -c 'import csv,json,sys
rows=list(csv.DictReader(open(sys.argv[1],encoding="utf-8",errors="replace",newline="")))
json.dump(rows,open(sys.argv[2],"w",encoding="utf-8"),ensure_ascii=False,indent=1)' "$1" "$2" 2>/dev/null && return 0
  fi
  awk "$AWK_CSV"'
    NR == 1 { nh = parsecsv($0, h); printf "["; next }
    { n = parsecsv($0, f); printf "%s\n {", (NR > 2 ? "," : "")
      for (i = 1; i <= nh; i++) printf "%s\"%s\": \"%s\"", (i > 1 ? ", " : ""), jesc(h[i]), jesc(f[i]); printf "}" }
    END { if (NR == 0) printf "["; print "\n]" }' "$1" > "$2"
}

# Date helpers for awk: dfc(y,m,d) -> days since epoch; utc(epoch) -> "YYYY-MM-DD HH:MM:SS";
# loc2utc("YYYY-MM-DD HH:MM:SS", "+HHMM") -> UTC string
AWK_TIME='
function dfc(y, m, d) { if (m <= 2) { y -= 1; m += 9 } else m -= 3; return 365*y + int(y/4) - int(y/100) + int(y/400) + int((m*306 + 5)/10) + (d - 1) - 719468 }
function utc(e,    z, era, doe, yoe, y, doy, mp, d, m, s) {
  e = int(e); s = e % 86400; z = (e - s) / 86400; if (s < 0) { s += 86400; z -= 1 }
  z += 719468; era = int(z / 146097); doe = z - era * 146097
  yoe = int((doe - int(doe/1460) + int(doe/36524) - int(doe/146096)) / 365); y = yoe + era * 400
  doy = doe - (365*yoe + int(yoe/4) - int(yoe/100)); mp = int((5*doy + 2)/153); d = doy - int((153*mp + 2)/5) + 1
  m = mp + (mp < 10 ? 3 : -9); if (m <= 2) y++
  return sprintf("%04d-%02d-%02d %02d:%02d:%02d", y, m, d, int(s/3600), int((s%3600)/60), s%60)
}
function loc2utc(ts, off,    y, mo, d, h, mi, se, sg, o) {
  y = substr(ts,1,4)+0; mo = substr(ts,6,2)+0; d = substr(ts,9,2)+0; h = substr(ts,12,2)+0; mi = substr(ts,15,2)+0; se = substr(ts,18,2)+0
  sg = (substr(off,1,1) == "-") ? -1 : 1; o = sg * ((substr(off,2,2)+0)*3600 + (substr(off,4,2)+0)*60)
  return utc(dfc(y, mo, d)*86400 + h*3600 + mi*60 + se - o)
}
function mon(s) { return (index("JanFebMarAprMayJunJulAugSepOctNovDec", s) + 2) / 3 }
'
LOCAL_OFF=$(date +%z)

# ----- lib/report.sh -----
# MacForensics - HTML report, merges, manifest (bash 3.2 + awk)
# shellcheck shell=bash

csv_table() { # file [maxrows]
  local f="$1" max="${2:-500}"
  if [ ! -s "$f" ] || [ "$(wc -l < "$f")" -le 1 ]; then echo '<p class="muted">No data.</p>'; return; fi
  awk -v max="$max" "$AWK_CSV"'
    NR == 1 { nh = parsecsv($0, h); printf "<div class=\"tw\"><table><thead><tr>"; for (i = 1; i <= nh; i++) printf "<th>%s</th>", hesc(h[i]); printf "</tr></thead><tbody>"; next }
    NR - 1 <= max { n = parsecsv($0, f); printf "<tr>"; for (i = 1; i <= nh; i++) printf "<td>%s</td>", hesc(f[i]); printf "</tr>\n" }
    END { printf "</tbody></table></div>"; if (NR - 1 > max) printf "<p class=\"muted\">Showing %d of %d rows - see CSV/JSON in the data folder.</p>", max, NR - 1; print "" }' "$f"
}
html_esc() { printf '%s' "$1" | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g' -e 's/"/\&quot;/g'; }

merge_state() { # merge per-module findings / timeline / permission errors / status into data/
  { csv_line Severity Category Item Reason; cat "$STATE"/findings/*.csv 2>/dev/null; } > "$DATA/SuspiciousFindings.csv"
  { csv_line Module Target Error; cat "$STATE"/permerr/*.csv 2>/dev/null; } > "$DATA/PermissionErrors.csv"
  { csv_line Module Status Seconds Rows Note; for m in $ALL_MODULES; do [ -f "$STATE/status/$m.csv" ] && cat "$STATE/status/$m.csv"; done; } > "$CASE/collector_status.csv"
  if [ "$OPT_TIMELINE" = 1 ] || ls "$STATE"/timeline/*.csv >/dev/null 2>&1; then
    { csv_line Timestamp_UTC Source EventType Description Artifact
      cat "$STATE"/timeline/*.csv 2>/dev/null | grep '^"[0-9][0-9][0-9][0-9]-' | LC_ALL=C sort -r -u; } > "$CASE/timeline.csv"
  fi
}

build_report() {
  local out="$CASE/report.html" tlmax="${TIMELINE_MAX:-5000}"
  local nf hi me lo
  nf=$(( $(wc -l < "$DATA/SuspiciousFindings.csv") - 1 ))
  hi=$(grep -c '^"High"' "$DATA/SuspiciousFindings.csv"); me=$(grep -c '^"Medium"' "$DATA/SuspiciousFindings.csv"); lo=$(grep -c '^"Low"' "$DATA/SuspiciousFindings.csv")
  local css='body{font-family:-apple-system,Helvetica Neue,Arial,sans-serif;margin:20px;background:#f4f6f8;color:#222}h1{margin:0}.muted{color:#777}.cards{display:flex;flex-wrap:wrap;gap:8px}.card{background:#fff;border-radius:6px;padding:8px 12px;min-width:120px;box-shadow:0 1px 3px #0002;display:flex;flex-direction:column}.card span{font-size:22px;color:#0b5394}.card.err{border-left:4px solid #c00}.card.part{border-left:4px solid #e67e22}.sev{display:flex;gap:10px;margin:10px 0}.sev div{padding:10px 18px;border-radius:6px;color:#fff;font-size:18px}.h{background:#c0392b}.m{background:#e67e22}.l{background:#7f8c8d}table{border-collapse:collapse;width:100%;font-size:12px;background:#fff}th,td{border:1px solid #ddd;padding:3px 6px;text-align:left;vertical-align:top;word-break:break-word}th{background:#0b5394;color:#fff;position:sticky;top:0}.tw{max-height:500px;overflow:auto}tr.High td:first-child{background:#f5b7b1}tr.Medium td:first-child{background:#fad7a0}details{margin:4px 0}details.mod>summary{font-size:16px;font-weight:bold;background:#fff;padding:6px;cursor:pointer;border-radius:4px}details details{margin-left:16px}.errtxt{color:#c00}.warn{background:#fff6e9;border-left:5px solid #e67e22;padding:6px 12px}input,select{padding:4px;margin:4px 0}input{width:300px}#fnd td:nth-child(-n+2),#tl td:nth-child(-n+3){white-space:nowrap}code{background:#eef2f7;padding:1px 4px;border-radius:3px}'
  local js="function tlf(){var s=document.getElementById('tls').value,q=document.getElementById('tlq').value.toLowerCase();document.querySelectorAll('#tl tbody tr').forEach(function(r){r.style.display=((!s||r.getAttribute('data-s')==s)&&r.innerText.toLowerCase().indexOf(q)>-1)?'':'none'})}function flt(v){v=v.toLowerCase();document.querySelectorAll('#fnd tbody tr').forEach(function(r){r.style.display=r.innerText.toLowerCase().indexOf(v)>-1?'':'none'})}"
  {
    printf '<!DOCTYPE html><html><head><meta charset="utf-8"><title>MacForensics - %s</title><style>%s</style><script>%s</script></head><body>\n' "$(html_esc "$HOSTNAME_S")" "$css" "$js"
    echo '<h1>MacForensics Live Triage Report</h1>'
    printf '<p class="muted">Host: <b>%s</b> &middot; %s &middot; Run by: %s (sudo user: %s) &middot; Generated: %s &middot; Root: %s &middot; Full Disk Access: %s &middot; MacForensics %s</p>\n' \
      "$(html_esc "$HOSTNAME_S")" "$(html_esc "$OS_DESC")" "$(html_esc "$(id -un)")" "$(html_esc "${SUDO_USER:--}")" "$(date '+%Y-%m-%d %H:%M:%S %z')" "$IS_ROOT_TXT" "$FDA_TXT" "$MF_VERSION"
    [ "$IS_ROOT" = 1 ] || echo '<p class="errtxt"><b>Warning:</b> collected without root (sudo) - results are incomplete.</p>'
    [ "$HAS_FDA" = 1 ] || echo '<p class="warn"><b>Full Disk Access not detected.</b> TCC-protected data (Safari, TCC.db, Mail, Messages, some user Library folders, KnowledgeC) may be missing. See the Permission errors section and grant Full Disk Access to Terminal (or the RTR sensor) before re-running.</p>'
    echo '<h2>Summary</h2><div class="cards">'
    awk "$AWK_CSV"'NR > 1 { parsecsv($0, f); c = (f[2] == "Error") ? " err" : ((f[2] == "Partial") ? " part" : "")
      printf "<div class=\"card%s\"><b>%s</b><span>%s</span><small>%s &middot; %ss</small></div>", c, hesc(f[1]), hesc(f[4]), hesc(f[2]), hesc(f[3]) }' "$CASE/collector_status.csv"
    echo '</div>'
    printf '<h2>Suspicious findings (%s)</h2><div class="sev"><div class="h">High: %s</div><div class="m">Medium: %s</div><div class="l">Low: %s</div></div>\n' "$nf" "$hi" "$me" "$lo"
    echo '<p class="muted">Heuristic indicators only - each requires analyst verification.</p><input placeholder="Filter findings..." onkeyup="flt(this.value)">'
    echo '<div class="tw"><table id="fnd"><thead><tr><th>Severity</th><th>Category</th><th>Item</th><th>Reason</th></tr></thead><tbody>'
    awk "$AWK_CSV"'NR > 1 { parsecsv($0, f); o = (f[1] == "High") ? 0 : ((f[1] == "Medium") ? 1 : 2)
      printf "%d\t%s\t<tr class=\"%s\"><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>\n", o, f[2], hesc(f[1]), hesc(f[1]), hesc(f[2]), hesc(f[3]), hesc(f[4]) }' "$DATA/SuspiciousFindings.csv" | LC_ALL=C sort -t "	" -k1,1n -k2,2 | cut -f3-
    echo '</tbody></table></div>'
    local npe; npe=$(( $(wc -l < "$DATA/PermissionErrors.csv") - 1 ))
    printf '<h2>Permission errors (%s)</h2><p class="muted">Items that could not be read (not root, no Full Disk Access, or SIP-protected). Missing data is not evidence of absence.</p>' "$npe"
    if [ "$npe" -gt 0 ]; then csv_table "$DATA/PermissionErrors.csv" 500; fi
    if [ -f "$CASE/timeline.csv" ]; then
      local ntl; ntl=$(( $(wc -l < "$CASE/timeline.csv") - 1 ))
      printf '<h2>Timeline (%s events)</h2><details class="mod" open><summary>Timeline (UTC)</summary><select id="tls" onchange="tlf()"><option value="">All sources</option>' "$ntl"
      awk "$AWK_CSV"'NR > 1 { parsecsv($0, f); print f[2] }' "$CASE/timeline.csv" | LC_ALL=C sort -u | while IFS= read -r s; do printf '<option>%s</option>' "$(html_esc "$s")"; done
      echo '</select> <input id="tlq" placeholder="Search timeline..." onkeyup="tlf()">'
      [ "$ntl" -gt "$tlmax" ] && printf '<p class="muted">Showing newest %s of %s events - full timeline in timeline.csv.</p>' "$tlmax" "$ntl"
      echo '<div class="tw"><table id="tl"><thead><tr><th>Timestamp (UTC)</th><th>Source</th><th>Event</th><th>Description</th><th>Artifact</th></tr></thead><tbody>'
      awk -v max="$tlmax" "$AWK_CSV"'NR > 1 && NR - 1 <= max { parsecsv($0, f); printf "<tr data-s=\"%s\"><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>\n", hesc(f[2]), hesc(f[1]), hesc(f[2]), hesc(f[3]), hesc(f[4]), hesc(f[5]) }' "$CASE/timeline.csv"
      echo '</tbody></table></div></details>'
    fi
    if ls "$DATA"/Browsers_*.csv >/dev/null 2>&1; then
      echo '<h2>Browsers</h2><p class="muted">Privacy: cookie values, passwords, payment-card data and session tokens are <b>not</b> collected. Cookie and login tables are metadata only. Raw DB copies in <code>browsers/raw/</code> (if present) may contain secrets or URLs with tokens &mdash; treat as sensitive evidence.</p>'
      local k f seen=" "
      for k in Inventory Extensions Downloads History Searches Settings Cookies Logins TopSites Profiles RawCopies Status; do
        f="$DATA/Browsers_$k.csv"; [ -f "$f" ] || continue; seen="$seen$k "
        case "$k" in Inventory|Extensions|Downloads|History) o=' open' ;; *) o='' ;; esac
        printf '<details%s><summary>%s (%s)</summary>' "$o" "$k" "$(( $(wc -l < "$f") - 1 ))"; csv_table "$f" 500; echo '</details>'
      done
      for f in "$DATA"/Browsers_*.csv; do k=$(basename "$f" .csv); k=${k#Browsers_}; case "$seen" in *" $k "*) continue ;; esac
        printf '<details><summary>%s (%s)</summary>' "$(html_esc "$k")" "$(( $(wc -l < "$f") - 1 ))"; csv_table "$f" 500; echo '</details>'; done
      printf '<details open><summary>Browser findings</summary>'
      { head -1 "$DATA/SuspiciousFindings.csv"; grep '^"[A-Za-z]*","Browsers"' "$DATA/SuspiciousFindings.csv"; } > "$STATE/tmp/bf.csv"; csv_table "$STATE/tmp/bf.csv" 500; rm -f "$STATE/tmp/bf.csv"
      echo '</details>'
    fi
    echo '<h2>Collector details</h2>'
    awk "$AWK_CSV"'NR > 1 { parsecsv($0, f); print f[1] "\t" f[2] "\t" f[3] "\t" f[5] }' "$CASE/collector_status.csv" | while IFS="	" read -r m st sec note; do
      [ "$m" = Browsers ] && continue
      printf '<details class="mod"><summary>%s <small>[%s, %ss]</small></summary>' "$m" "$st" "$sec"
      [ -n "$note" ] && printf '<p class="muted">%s</p>' "$(html_esc "$note")"
      for f in "$DATA/${m}"_*.csv; do [ -f "$f" ] || continue; k=$(basename "$f" .csv); k=${k#"${m}"_}
        printf '<details><summary>%s (%s)</summary>' "$(html_esc "$k")" "$(( $(wc -l < "$f") - 1 ))"; csv_table "$f" 500; echo '</details>'; done
      if [ -d "$CASE/raw/$m" ]; then printf '<p class="muted">Raw command output: raw/%s/ (%s files)</p>' "$m" "$(ls "$CASE/raw/$m" | wc -l | tr -d ' ')"; fi
      echo '</details>'
    done
    echo '</body></html>'
  } > "$out"
}

write_manifest() {
  ( cd "$CASE" && find . -type f ! -name manifest_sha256.txt ! -path './state/*' | LC_ALL=C sort | while IFS= read -r f; do printf '%s  %s\n' "$(sha256_file "$f")" "${f#./}"; done ) > "$CASE/manifest_sha256.txt"
}

# ----- modules/Applications.sh -----
# Applications - app bundles (/Applications, ~/Applications, /System/Applications, Utilities) with bundle id, version,
# code signature, notarization (spctl), quarantine xattr, date added; pkg receipts
# shellcheck shell=bash
_app_row() { # scope user app
  local scope="$1" user="$2" a="$3" ip id ver ex cs sig auth team nt qa added mt base
  ip="$a/Contents/Info.plist"
  id=$(plist_raw "$ip" CFBundleIdentifier); ver=$(plist_raw "$ip" CFBundleShortVersionString); ex=$(plist_raw "$ip" CFBundleExecutable)
  mt=$(file_mtime_utc "$a"); added=""
  if have mdls; then added=$(mdls -raw -name kMDItemDateAdded "$a" 2>/dev/null); case "$added" in *null*) added="" ;; *) added=$(printf '%s' "$added" | cut -c1-19) ;; esac; fi
  qa=$(xattr -p com.apple.quarantine "$a" 2>/dev/null)
  if [ "$scope" = System ]; then
    ds_row Apps "$scope" "$user" "$a" "$id" "$ver" "$ex" "SSV" "" "" "" "" "$added" "$mt"; return
  fi
  cs=$(codesign_info "$a"); sig="${cs%%|*}"; cs="${cs#*|}"; auth="${cs%%|*}"; team="${cs#*|}"
  nt=""
  if [ "$QUICK" != 1 ] && have spctl; then nt=$(with_timeout 60 spctl -a -vv -t exec "$a" 2>&1 | tr '\n' ' ' | sed 's#^.*: ##'); fi
  ds_row Apps "$scope" "$user" "$a" "$id" "$ver" "$ex" "$sig" "$auth" "$team" "$nt" "$qa" "$added" "$mt"
  tl_add "$added" Applications "App added" "$a ($id $ver)" "kMDItemDateAdded"
  [ -n "$added" ] || tl_add "$mt" Applications "App bundle modified" "$a ($id $ver)" "mtime"
  base=$(basename "$a" .app)
  case "$sig" in unsigned|invalid) finding Medium Applications "$a ($id)" "Application is $sig" ;; adhoc) finding Low Applications "$a ($id)" "Application is ad-hoc signed" ;; esac
  case "$nt" in *rejected*) finding Medium Applications "$a ($id)" "Gatekeeper/notarization assessment: $nt" ;; esac
  case "$(lower "$base")" in *anydesk*|*teamviewer*|*screenconnect*|*connectwise*|*splashtop*|*rustdesk*|*ngrok*|*logmein*|*gotoassist*|*remotepc*|*chrome\ remote*|*parsec*|*atera*|*supremo*|*dwagent*|*remoteutilities*|*tor\ browser*|*vnc*)
    finding Medium Applications "$a ($id $ver)" "Remote-access / dual-use tool installed" ;; esac
  if [ -n "$added" ]; then local ae; ae=$(date -j -u -f '%Y-%m-%d %H:%M:%S' "$added" +%s 2>/dev/null || date -u -d "$added" +%s 2>/dev/null)
    [ -n "$ae" ] && [ $(( $(epoch_now) - ae )) -lt 1209600 ] && finding Low Applications "$a ($id) added $added UTC" "Application added in the last 14 days"; fi
  case "$scope" in User) [ -n "$qa" ] || finding Low Applications "$a" "App in user Applications folder without quarantine attribute (not downloaded via a quarantine-aware app, or attribute removed)" ;; esac
  return 0
}
collect_Applications() {
  ds_init Apps Scope User Path BundleID Version Executable Signing Authority TeamID Gatekeeper Quarantine DateAdded_UTC Modified_UTC
  local a u home
  for a in /Applications/*.app /Applications/*/*.app /Applications/Utilities/*.app; do [ -d "$a" ] && _app_row Applications "" "$a"; done
  list_user_homes | while IFS="	" read -r u home; do
    for a in "$home"/Applications/*.app "$home"/Applications/*/*.app; do [ -d "$a" ] && _app_row User "$u" "$a"; done
    [ "$HAS_FDA" = 1 ] || continue   # Downloads/Desktop are TCC prompt folders: only touched with Full Disk Access
    for a in "$home"/Downloads/*.app "$home"/Desktop/*.app; do [ -d "$a" ] && { _app_row User "$u" "$a"; finding Low Applications "$a" "App bundle stored in Downloads/Desktop"; }; done
  done
  for a in /System/Applications/*.app /System/Applications/Utilities/*.app; do [ -d "$a" ] && _app_row System "" "$a"; done
  ds_init Packages PackageID Version InstallTime_UTC Volume Location
  if have pkgutil; then
    pkgutil --pkgs 2>/dev/null > "$STATE/tmp/pkgs.txt"
    local p info n=0
    while read -r p; do
      n=$((n+1)); [ "$QUICK" = 1 ] && [ $n -gt 300 ] && break
      info=$(pkgutil --pkg-info "$p" 2>/dev/null)
      ds_row Packages "$p" "$(printf '%s\n' "$info" | sed -n 's/^version: //p')" "$(epoch_to_utc "$(printf '%s\n' "$info" | sed -n 's/^install-time: //p')")" "$(printf '%s\n' "$info" | sed -n 's/^volume: //p')" "$(printf '%s\n' "$info" | sed -n 's/^location: //p')"
    done < "$STATE/tmp/pkgs.txt"
    tl_from_ds Packages 3 Applications "Package installed" "1+2" "=pkgutil"
  fi
  return 0
}

# ----- modules/Browsers.sh -----
# Browsers - Safari, Chromium family (Chrome, Edge, Brave, Vivaldi, Opera, Opera GX, Arc, Chromium) and Firefox:
# inventory, profiles, extensions, settings/policies, history, downloads, searches, cookie + login METADATA.
# Never collects cookie values, passwords, payment cards or session tokens. DBs are copied first; originals never opened.
# shellcheck shell=bash

BR_CHROMIUM='Chrome|Google/Chrome
Edge|Microsoft Edge
Brave|BraveSoftware/Brave-Browser
Vivaldi|Vivaldi
Opera|com.operasoftware.Opera
OperaGX|com.operasoftware.OperaGX
Arc|Arc/User Data
Chromium|Chromium'

_br_status() { ds_row Status "$@"; }
_br_copy() { # src user browser profile -> echo copy path (also raw-copies when requested / no sqlite)
  local src="$1" u="$2" b="$3" p="$4" c rd
  [ -f "$src" ] || return 1
  c=$(copy_db "$src" "$STATE/tmp/br/$u/$b/$p") || { _br_status "$u" "$b" "$p" "$(basename "$src")" "CopyFailed" "permission / TCC"; return 1; }
  if [ "$OPT_BRAW" = 1 ] || [ -z "$SQLITE" ]; then
    rd="$CASE/browsers/raw/$u/$b/$p"; mkdir -p "$rd"
    local f; for f in "$c" "$c-wal" "$c-shm"; do [ -f "$f" ] || continue; cp -p "$f" "$rd/" && ds_row RawCopies "$u" "$b" "$p" "$src${f#"$c"}" "$rd/$(basename "$f")" "$(sha256_file "$f")"; done
  fi
  [ -n "$SQLITE" ] || return 1
  printf '%s\n' "$c"
}
_json_to_text() { # file -> JSON text (plist or JSON input)
  if have plutil; then plutil -convert json -o - "$1" 2>/dev/null | sed 's#\\/#/#g'
  elif [ -n "$PY" ]; then "$PY" -c 'import sys,json,plistlib
p=sys.argv[1]
try: d=plistlib.load(open(p,"rb"))
except Exception: d=json.load(open(p))
print(json.dumps(d,default=str,separators=(",",":")))' "$1" 2>/dev/null
  else tr -d '\n' < "$1"; fi
}
_ext_flags() { # user browser id name perms update_url source
  local u="$1" b="$2" id="$3" nm="$4" perms="$5" upd="$6" src="$7" off=0
  case "$upd" in ""|*clients2.google.com/service/update2/crx*|*edge.microsoft.com/extensionwebstorebase*|*brave.com*|*opera.com*) ;; *) off=1 ;; esac
  case "$src" in *addons.mozilla.org*|"") ;; file:*|http:*) off=1 ;; esac
  [ $off = 1 ] && finding Medium Browsers "$b ($u): $nm [$id] update/source=$upd$src" "Extension installed from outside the official store"
  case "$perms" in *'<all_urls>'*|*nativeMessaging*|*debugger*|*'"proxy"'*|*webRequestBlocking*|*'"cookies"'*|*'"management"'*|*'*://*/*'*)
    if [ $off = 1 ]; then finding High Browsers "$b ($u): $nm [$id]" "Off-store extension with high-risk permissions: $(printf '%s' "$perms" | cut -c1-200)"
    else finding Low Browsers "$b ($u): $nm [$id]" "Extension with broad permissions: $(printf '%s' "$perms" | cut -c1-200)"; fi ;;
  esac
}
_url_flags() { # user browser kind url detail
  case "$4" in
    http://[0-9]*.[0-9]*.[0-9]*.[0-9]*[:/]*|https://[0-9]*.[0-9]*.[0-9]*.[0-9]*[:/]*) finding Medium Browsers "$2 ($1) $3: $4" "Download/visit to a bare IP address" ;;
    *cdn.discordapp.com*|*pastebin.com*|*transfer.sh*|*ngrok*|*mega.nz*|*anonfiles*|*file.io*|*temp.sh*|*trycloudflare.com*) finding Medium Browsers "$2 ($1) $3: $4" "File-sharing / tunnelling service often abused for payload delivery" ;;
  esac
}

_br_safari() { # user home
  local u="$1" h="$2" sd="$2/Library/Safari" c k v
  [ -d "$sd" ] || return 0
  ds_row Profiles "$u" Safari Default "$sd" "$(file_mtime_utc "$sd")"
  if ! ls "$sd" >/dev/null 2>&1; then perm_err "$sd ($u)" "Safari data is TCC-protected - Full Disk Access required"; _br_status "$u" Safari Default All "PermissionDenied" "Full Disk Access required"; return 0; fi
  if [ "$OPT_SKIP_BHIST" != 1 ]; then
    if c=$(_br_copy "$sd/History.db" "$u" Safari Default); then
      sq_ds History "$c" "SELECT datetime(v.visit_time + 978307200, 'unixepoch'), i.url, v.title, i.visit_count, CASE WHEN v.origin = 1 THEN 'synced (iCloud)' ELSE 'local' END || CASE WHEN v.load_successful = 0 THEN ' load_failed' ELSE '' END FROM history_visits v JOIN history_items i ON i.id = v.history_item WHERE v.visit_time > $CUT_SAFARI ORDER BY v.visit_time DESC LIMIT $HIST_CAP" "$u" Safari Default
      _br_status "$u" Safari Default History.db OK ""
    fi
    if [ -f "$sd/Downloads.plist" ]; then
      plist_dicts_csv "$sd/Downloads.plist" 2 DownloadEntryDateAddedKey DownloadEntryURL DownloadEntryPath DownloadEntryProgressTotalToLoad DownloadEntryRemoveWhenDoneKey DownloadEntryDateFinishedKey \
        | awk -v pre="$(csv_line "$u" Safari Default)" "$AWK_CSV"'{ n = parsecsv($0, f); t = f[1]; sub(/T/, " ", t); sub(/Z$/, "", t); fin = f[6]; sub(/T/, " ", fin); sub(/Z$/, "", fin)
             line = pre; v[1] = t; v[2] = f[2]; v[3] = f[3]; v[4] = f[4]; v[5] = ""; v[6] = (fin != "" ? "finished " fin : "")
             for (i = 1; i <= 6; i++) { s = v[i]; gsub(/"/, "\"\"", s); line = line ",\"" s "\"" } print line }' >> "$(ds_file Downloads)"
      [ "$OPT_BRAW" = 1 ] && { mkdir -p "$CASE/browsers/raw/$u/Safari/Default"; cp -p "$sd/Downloads.plist" "$CASE/browsers/raw/$u/Safari/Default/"; }
    fi
    local ck="$h/Library/Containers/com.apple.Safari/Data/Library/Cookies/Cookies.binarycookies"
    [ -f "$ck" ] || ck="$h/Library/Cookies/Cookies.binarycookies"
    if [ -f "$ck" ]; then _br_status "$u" Safari Default Cookies.binarycookies "NotParsed" "binary cookie store; size $(file_stat "$ck" | cut -d'|' -f4) bytes, modified $(file_mtime_utc "$ck") UTC (use --browser-raw-copy + offline parser)"
      if [ "$OPT_BRAW" = 1 ]; then mkdir -p "$CASE/browsers/raw/$u/Safari/Default"; cp -p "$ck" "$CASE/browsers/raw/$u/Safari/Default/" 2>/dev/null && ds_row RawCopies "$u" Safari Default "$ck" "$CASE/browsers/raw/$u/Safari/Default/Cookies.binarycookies" "$(sha256_file "$ck")"; fi; fi
  fi
  # settings (sandboxed container prefs first, legacy location second)
  local sp="$h/Library/Containers/com.apple.Safari/Data/Library/Preferences/com.apple.Safari.plist"
  [ -f "$sp" ] || sp="$h/Library/Preferences/com.apple.Safari.plist"
  if [ -f "$sp" ]; then
    for k in HomePage NewWindowBehavior DownloadsPath AutoOpenSafeDownloads WarnAboutFraudulentWebsites ExtensionsEnabled IncludeDevelopMenu SearchProviderShortName AlwaysRestoreSessionAtLaunch; do
      v=$(plist_raw "$sp" "$k"); [ -n "$v" ] && ds_row Settings "$u" Safari Default "$k" "$v"
    done
    [ "$(plist_raw "$sp" WarnAboutFraudulentWebsites)" = false ] && finding Medium Browsers "Safari ($u): WarnAboutFraudulentWebsites=false" "Safari fraudulent-website warning disabled"
  fi
  # extensions: Safari web/app extensions registered with pluginkit (as the user) + Extensions.plist state
  if have pluginkit; then
    local pk
    for pk in com.apple.Safari.web-extension com.apple.Safari.extension com.apple.Safari.content-blocker; do
      if [ "$IS_ROOT" = 1 ] && [ "$u" != root ]; then sudo -n -u "$u" pluginkit -mAvvv -p "$pk" 2>/dev/null; else pluginkit -mAvvv -p "$pk" 2>/dev/null; fi
    done | awk -v pre="$(csv_line "$u" Safari Default)" '
      function q(s){ gsub(/"/,"\"\"",s); return "\"" s "\"" }
      function out(){ if (id != "") print pre "," q(id) "," q(nm) "," q(ver) "," q(en) "," q("") "," q("pluginkit") "," q(path) "," q(ts); id = "" }
      /^[ +\-!=?]+[A-Za-z0-9._-]+\([^)]*\)/ { out(); l = $0; en = (l ~ /^ *\+/) ? "enabled" : ((l ~ /^ *-/) ? "disabled" : "registered"); sub(/^[ +\-!=?]+/, "", l); id = l; sub(/\(.*/, "", id); ver = l; sub(/^[^(]*\(/, "", ver); sub(/\).*/, "", ver); nm = ""; path = ""; ts = ""; next }
      /Path = / { path = $0; sub(/.*Path = /, "", path) } /Display Name = / { nm = $0; sub(/.*Display Name = /, "", nm) } /Timestamp = / { ts = $0; sub(/.*Timestamp = /, "", ts) }
      END { out() }' >> "$(ds_file Extensions)"
  fi
  for k in WebExtensions AppExtensions; do
    local ep="$h/Library/Containers/com.apple.Safari/Data/Library/Safari/$k/Extensions.plist"
    [ -f "$ep" ] || continue
    plist_xml "$ep" | awk -v pre="$(csv_line "$u" Safari Default)" -v src="$k" '
      function q(s){ gsub(/"/,"\"\"",s); return "\"" s "\"" }
      { l = $0; sub(/^[ \t]+/, "", l) }
      l ~ /^<dict>/ { d++; next } l ~ /^<\/dict>/ { if (d == 2 && id != "") print pre "," q(id) "," q("") "," q("") "," q(en) "," q(perm) "," q("Extensions.plist (" src ")") "," q("") "," q(""); if (d == 2) { id = ""; en = ""; perm = "" } d--; next }
      l ~ /^<key>/ { k = l; sub(/^<key>/, "", k); sub(/<\/key>.*/, "", k); gsub(/&lt;/, "<", k); gsub(/&gt;/, ">", k); gsub(/&amp;/, "\\&", k); if (d == 1) id = k; else if (d >= 3 && length(perm) < 300) perm = perm (perm == "" ? "" : " ") k; next }
      d == 2 && k == "Enabled" && l ~ /^<(true|false)\/>/ { en = (l ~ /true/) ? "enabled" : "disabled" }
      d >= 3 && l ~ /^<string>/ { s = l; sub(/^<string>/, "", s); sub(/<\/string>.*/, "", s); if (length(perm) < 300) perm = perm (perm == "" ? "" : " ") s }' >> "$(ds_file Extensions)"
  done
}

_br_chromium_profile() { # user browser profile dir
  local u="$1" b="$2" p="$3" d="$4" c ck id vd mf nm ver perms upd loc msgs inst fw st cut="$CUT_CHROME"
  ds_row Profiles "$u" "$b" "$p" "$d" "$(file_mtime_utc "$d")"
  if [ "$OPT_SKIP_BHIST" != 1 ]; then
    if c=$(_br_copy "$d/History" "$u" "$b" "$p"); then
      sq_ds History "$c" "SELECT datetime(v.visit_time/1000000-11644473600,'unixepoch'), u.url, u.title, u.visit_count, 'transition=' || (v.transition & 255) FROM visits v JOIN urls u ON u.id = v.url WHERE v.visit_time > $cut ORDER BY v.visit_time DESC LIMIT $HIST_CAP" "$u" "$b" "$p"
      sq_ds Downloads "$c" "SELECT datetime(d.start_time/1000000-11644473600,'unixepoch'), COALESCE((SELECT c.url FROM downloads_url_chains c WHERE c.id = d.id ORDER BY c.chain_index DESC LIMIT 1), d.tab_url), d.target_path, d.total_bytes, d.referrer, 'mime=' || d.mime_type || ' danger_type=' || d.danger_type || ' state=' || d.state FROM downloads d WHERE d.start_time > $cut ORDER BY d.start_time DESC LIMIT $HIST_CAP" "$u" "$b" "$p"
      sq_ds Searches "$c" "SELECT datetime(u.last_visit_time/1000000-11644473600,'unixepoch'), k.term, u.url FROM keyword_search_terms k JOIN urls u ON u.id = k.url_id WHERE u.last_visit_time > $cut ORDER BY u.last_visit_time DESC LIMIT $HIST_CAP" "$u" "$b" "$p"
      _br_status "$u" "$b" "$p" History OK ""
    fi
    ck="$d/Network/Cookies"; [ -f "$ck" ] || ck="$d/Cookies"
    if c=$(_br_copy "$ck" "$u" "$b" "$p"); then
      sq_ds Cookies "$c" "SELECT host_key, name, datetime(creation_utc/1000000-11644473600,'unixepoch'), CASE WHEN expires_utc = 0 THEN 'session' ELSE datetime(expires_utc/1000000-11644473600,'unixepoch') END, is_secure, is_httponly, datetime(last_access_utc/1000000-11644473600,'unixepoch') FROM cookies ORDER BY last_access_utc DESC LIMIT $HIST_CAP" "$u" "$b" "$p"
    fi
    if c=$(_br_copy "$d/Login Data" "$u" "$b" "$p"); then
      sq_ds Logins "$c" "SELECT origin_url, username_value, datetime(date_created/1000000-11644473600,'unixepoch'), times_used, CASE WHEN date_last_used > 0 THEN datetime(date_last_used/1000000-11644473600,'unixepoch') ELSE '' END FROM logins ORDER BY date_created DESC" "$u" "$b" "$p"
    fi
    if c=$(_br_copy "$d/Web Data" "$u" "$b" "$p"); then
      local ac cc; ac=$(sq "$c" "SELECT count(*) FROM autofill" | tr -d "$RSEP"); cc=$(sq "$c" "SELECT count(*) FROM credit_cards" | tr -d "$RSEP")
      ds_row Settings "$u" "$b" "$p" "AutofillEntries(count only)" "$ac"; ds_row Settings "$u" "$b" "$p" "SavedCards(count only)" "$cc"
    fi
  fi
  # extensions
  for vd in "$d"/Extensions/*/*; do
    mf="$vd/manifest.json"; [ -f "$mf" ] || continue
    id=$(basename "$(dirname "$vd")")
    nm=$(plist_raw "$mf" name); ver=$(plist_raw "$mf" version); upd=$(plist_raw "$mf" update_url)
    perms="$(plist_json "$mf" permissions) $(plist_json "$mf" host_permissions)"
    case "$nm" in __MSG_*__) loc=$(plist_raw "$mf" default_locale); k="${nm#__MSG_}"; k="${k%__}"
      for msgs in "$vd/_locales/${loc:-en}/messages.json" "$vd/_locales/en/messages.json" "$vd/_locales/en_US/messages.json"; do
        [ -f "$msgs" ] || continue; v=$(plist_raw "$msgs" "$k.message"); [ -n "$v" ] || v=$(plist_raw "$msgs" "$(lower "$k").message"); [ -n "$v" ] && { nm="$v"; break; }; done ;; esac
    inst=""; fw=""; st=""
    for sp in "$d/Secure Preferences" "$d/Preferences"; do
      [ -f "$sp" ] || continue
      [ -n "$inst" ] || inst=$(plist_raw "$sp" "extensions.settings.$id.install_time")
      [ -n "$fw" ] || fw=$(plist_raw "$sp" "extensions.settings.$id.from_webstore")
      [ -n "$st" ] || st=$(plist_raw "$sp" "extensions.settings.$id.state")
    done
    case "$inst" in [0-9]*) inst=$(epoch_to_utc $(( inst / 1000000 - 11644473600 ))) ;; esac
    ds_row Extensions "$u" "$b" "$p" "$id" "$nm" "$ver" "$( [ "$st" = 0 ] && echo disabled || echo enabled)" "$perms" "update_url=$upd from_webstore=$fw" "$vd" "$inst"
    _ext_flags "$u" "$b" "$id" "$nm" "$perms" "$upd" ""
  done
  # settings
  local pf="$d/Preferences"
  if [ -f "$pf" ]; then
    for k in homepage homepage_is_newtabpage session.restore_on_startup session.startup_urls default_search_provider_data.template_url_data.keyword default_search_provider_data.template_url_data.url proxy.mode proxy.server proxy.pac_url download.default_directory; do
      v=$(plist_json "$pf" "$k"); v="${v#\"}"; v="${v%\"}"; [ -n "$v" ] && ds_row Settings "$u" "$b" "$p" "$k" "$v"
    done
    v=$(plist_json "$pf" proxy.mode); case "$v" in *fixed_servers*|*pac_script*) finding Medium Browsers "$b ($u/$p) proxy: $v $(plist_json "$pf" proxy.server)$(plist_json "$pf" proxy.pac_url)" "Browser-level proxy configured" ;; esac
  fi
}

_br_firefox_profile() { # user profile dir
  local u="$1" d="$2" p c n i id nm ver act src sst inst loc cut="$CUT_FF" pf v
  p=$(basename "$d")
  ds_row Profiles "$u" Firefox "$p" "$d" "$(file_mtime_utc "$d")"
  if [ "$OPT_SKIP_BHIST" != 1 ]; then
    if c=$(_br_copy "$d/places.sqlite" "$u" Firefox "$p"); then
      sq_ds History "$c" "SELECT datetime(v.visit_date/1000000,'unixepoch'), p.url, p.title, p.visit_count, 'visit_type=' || v.visit_type FROM moz_historyvisits v JOIN moz_places p ON p.id = v.place_id WHERE v.visit_date > $cut ORDER BY v.visit_date DESC LIMIT $HIST_CAP" "$u" Firefox "$p"
      sq_ds Downloads "$c" "SELECT datetime(a.dateAdded/1000000,'unixepoch'), p.url, a.content, '', '', 'annotation' FROM moz_annos a JOIN moz_anno_attributes n ON n.id = a.anno_attribute_id JOIN moz_places p ON p.id = a.place_id WHERE n.name = 'downloads/destinationFileURI' AND a.dateAdded > $cut ORDER BY a.dateAdded DESC LIMIT $HIST_CAP" "$u" Firefox "$p"
      _br_status "$u" Firefox "$p" places.sqlite OK ""
    fi
    if c=$(_br_copy "$d/cookies.sqlite" "$u" Firefox "$p"); then
      sq_ds Cookies "$c" "SELECT host, name, datetime(creationTime/1000000,'unixepoch'), datetime(CASE WHEN expiry > 100000000000 THEN expiry/1000 ELSE expiry END,'unixepoch'), isSecure, isHttpOnly, datetime(lastAccessed/1000000,'unixepoch') FROM moz_cookies ORDER BY lastAccessed DESC LIMIT $HIST_CAP" "$u" Firefox "$p"
    fi
    if [ -f "$d/logins.json" ]; then   # metadata only: hostname + times (usernames/passwords are encrypted and never read)
      n=$(plist_raw "$d/logins.json" logins); i=0
      while [ -n "$n" ] && [ "$i" -lt "$n" ] 2>/dev/null; do
        v=$(plist_raw "$d/logins.json" "logins.$i.timeCreated"); case "$v" in [0-9]*) v=$(epoch_to_utc $(( ${v%%.*} / 1000 ))) ;; esac
        local lu; lu=$(plist_raw "$d/logins.json" "logins.$i.timeLastUsed"); case "$lu" in [0-9]*) lu=$(epoch_to_utc $(( ${lu%%.*} / 1000 ))) ;; esac
        ds_row Logins "$u" Firefox "$p" "$(plist_raw "$d/logins.json" "logins.$i.hostname")" "(encrypted - not collected)" "$v" "$(plist_raw "$d/logins.json" "logins.$i.timesUsed")" "$lu"
        i=$((i+1))
      done
      [ "$OPT_BRAW" = 1 ] && { mkdir -p "$CASE/browsers/raw/$u/Firefox/$p"; cp -p "$d/logins.json" "$CASE/browsers/raw/$u/Firefox/$p/" && ds_row RawCopies "$u" Firefox "$p" "$d/logins.json" "$CASE/browsers/raw/$u/Firefox/$p/logins.json" "$(sha256_file "$d/logins.json")"; }
    fi
  fi
  if [ -f "$d/extensions.json" ]; then
    n=$(plist_raw "$d/extensions.json" addons); i=0
    while [ -n "$n" ] && [ "$i" -lt "$n" ] 2>/dev/null; do
      loc=$(plist_raw "$d/extensions.json" "addons.$i.location")
      case "$loc" in app-builtin|app-system-defaults|app-system-addons) i=$((i+1)); continue ;; esac
      id=$(plist_raw "$d/extensions.json" "addons.$i.id"); nm=$(plist_raw "$d/extensions.json" "addons.$i.defaultLocale.name")
      ver=$(plist_raw "$d/extensions.json" "addons.$i.version"); act=$(plist_raw "$d/extensions.json" "addons.$i.active")
      src=$(plist_raw "$d/extensions.json" "addons.$i.sourceURI"); sst=$(plist_raw "$d/extensions.json" "addons.$i.signedState")
      inst=$(plist_raw "$d/extensions.json" "addons.$i.installDate"); case "$inst" in [0-9]*) inst=$(epoch_to_utc $(( ${inst%%.*} / 1000 ))) ;; esac
      local perms; perms="$(plist_json "$d/extensions.json" "addons.$i.userPermissions.permissions") $(plist_json "$d/extensions.json" "addons.$i.userPermissions.origins")"
      ds_row Extensions "$u" Firefox "$p" "$id" "$nm" "$ver" "$( [ "$act" = true ] && echo enabled || echo disabled)" "$perms" "source=$src signedState=$sst location=$loc" "$(plist_raw "$d/extensions.json" "addons.$i.path")" "$inst"
      _ext_flags "$u" Firefox "$id" "$nm" "$perms" "" "$src"
      case "$sst" in -*|0) finding Medium Browsers "Firefox ($u): $nm [$id] signedState=$sst" "Unsigned / broken-signature Firefox add-on" ;; esac
      i=$((i+1))
    done
  fi
  for pf in "$d/prefs.js" "$d/user.js"; do
    [ -f "$pf" ] || continue
    grep -E 'user_pref\("(browser\.startup\.homepage|network\.proxy\.(type|http|http_port|ssl|socks|autoconfig_url)|browser\.search\.(defaultenginename|order\.1)|xpinstall\.signatures\.required|browser\.download\.dir)"' "$pf" 2>/dev/null | while IFS= read -r v; do
      k=$(printf '%s' "$v" | sed 's/^user_pref("\([^"]*\)".*/\1/'); v=$(printf '%s' "$v" | sed 's/^user_pref("[^"]*", *\(.*\));.*/\1/')
      ds_row Settings "$u" Firefox "$p" "$(basename "$pf"):$k" "$v"
      case "$k=$v" in network.proxy.type=1|network.proxy.type=2) finding Medium Browsers "Firefox ($u/$p) $k=$v" "Firefox manual/PAC proxy configured" ;;
        xpinstall.signatures.required=false) finding Medium Browsers "Firefox ($u/$p) $k=$v" "Firefox add-on signature enforcement disabled" ;; esac
    done
  done
}

collect_Browsers() {
  local now; now=$(epoch_now)
  CUT_SAFARI=$(( now - BROWSER_DAYS * 86400 - 978307200 ))
  CUT_CHROME=$(( (now - BROWSER_DAYS * 86400 + 11644473600) * 1000000 ))
  CUT_FF=$(( (now - BROWSER_DAYS * 86400) * 1000000 ))
  ds_init Inventory Browser AppPath BundleID Version Signing TeamID
  ds_init Profiles User Browser Profile Path Modified_UTC
  ds_init History User Browser Profile VisitTime_UTC URL Title VisitCount Detail
  ds_init Downloads User Browser Profile Start_UTC URL TargetPath TotalBytes Referrer Detail
  ds_init Searches User Browser Profile Time_UTC Term URL
  ds_init Cookies User Browser Profile Host Name Created_UTC Expires_UTC Secure HttpOnly LastAccess_UTC
  ds_init Logins User Browser Profile OriginURL Username Created_UTC TimesUsed LastUsed_UTC
  ds_init Extensions User Browser Profile ID Name Version State Permissions Source Path Installed_UTC
  ds_init Settings User Browser Profile Setting Value
  ds_init RawCopies User Browser Profile Source Copy SHA256
  ds_init Status User Browser Profile Item Status Note
  [ -n "$SQLITE" ] || { log_msg WARN "sqlite3 not found - browser DBs will only be raw-copied"; echo "no sqlite3: raw copies only" > "$STATE/tmp/Browsers.note"; }
  [ "$OPT_BRAW" = 1 ] && log_msg WARN "Raw browser DB copies requested - browsers/raw contains SENSITIVE data (cookie values, password blobs)"
  local a cs
  for a in /Applications/Safari.app "/Applications/Google Chrome.app" "/Applications/Microsoft Edge.app" "/Applications/Brave Browser.app" /Applications/Firefox.app /Applications/Opera.app "/Applications/Opera GX.app" /Applications/Vivaldi.app /Applications/Arc.app /Applications/Chromium.app "/Applications/Tor Browser.app" /Applications/DuckDuckGo.app /Applications/Orion.app; do
    [ -d "$a" ] || continue; cs=$(codesign_info "$a")
    ds_row Inventory "$(basename "$a" .app)" "$a" "$(plist_raw "$a/Contents/Info.plist" CFBundleIdentifier)" "$(plist_raw "$a/Contents/Info.plist" CFBundleShortVersionString)" "${cs%%|*}" "$(echo "$cs" | cut -d'|' -f3)"
  done
  # default browser + managed browser policies
  local u home ls_p hand b rel d pd f
  for f in /Library/Managed\ Preferences/com.google.Chrome.plist /Library/Managed\ Preferences/com.microsoft.Edge.plist /Library/Managed\ Preferences/com.brave.Browser.plist /Library/Managed\ Preferences/org.mozilla.firefox.plist /Library/Preferences/com.google.Chrome.plist /Library/Preferences/com.microsoft.Edge.plist /Library/Preferences/org.mozilla.firefox.plist /Applications/Firefox.app/Contents/Resources/distribution/policies.json; do
    [ -f "$f" ] || continue
    ds_row Settings "(system)" "$(basename "$f" | sed 's/\.plist$//')" "-" "Policy:$f" "$(_json_to_text "$f" | cut -c1-4000)"
    grep -q 'ExtensionInstallForcelist\|ExtensionSettings' "$f" 2>/dev/null || _json_to_text "$f" | grep -q 'ExtensionInstallForcelist\|ExtensionSettings' && finding Low Browsers "$f" "Browser policy force-installs/configures extensions (verify it is from your MDM)"
  done
  list_user_homes > "$STATE/tmp/homes.txt"
  while IFS="	" read -r u home; do
    ls_p="$home/Library/Preferences/com.apple.LaunchServices/com.apple.launchservices.secure.plist"
    if [ -f "$ls_p" ]; then
      hand=$(plist_dicts_csv "$ls_p" 2 LSHandlerURLScheme LSHandlerRoleAll | grep '^"https"' | head -1 | cut -d, -f2 | tr -d '"')
      ds_row Settings "$u" "(system)" "-" "DefaultBrowser(https)" "${hand:-Safari (default)}"
    fi
    _br_safari "$u" "$home"
    printf '%s\n' "$BR_CHROMIUM" | while IFS='|' read -r b rel; do
      d="$home/Library/Application Support/$rel"
      [ -d "$d" ] || continue
      if ! ls "$d" >/dev/null 2>&1; then perm_err "$d" "not readable"; continue; fi
      if [ -f "$d/History" ] || [ -f "$d/Preferences" ]; then _br_chromium_profile "$u" "$b" Default "$d"; fi
      for pd in "$d"/Default "$d"/Profile\ * "$d"/Guest\ Profile; do [ -d "$pd" ] && _br_chromium_profile "$u" "$b" "$(basename "$pd")" "$pd"; done
    done
    for pd in "$home/Library/Application Support/Firefox/Profiles"/*; do [ -d "$pd" ] && _br_firefox_profile "$u" "$pd"; done
  done < "$STATE/tmp/homes.txt"
  rm -rf "$STATE/tmp/br"
  # timeline + heuristics on downloads / history
  tl_from_ds History 4 Browser "Visit" "2+5+6" 3
  tl_from_ds Downloads 4 Browser "Download" "2+5+6" 3
  tl_from_ds Extensions 11 Browser "Extension installed" "2+5+4" 3
  tl_from_ds Searches 4 Browser "Search" "2+5" 3
  awk "$AWK_CSV"'NR > 1 { parsecsv($0, f); print f[1] "\t" f[2] "\t" f[5] "\t" f[6] "\t" f[9] }' "$(ds_file Downloads)" | while IFS="	" read -r u b url tp det; do
    _url_flags "$u" "$b" download "$url" ""
    case "$det" in *danger_type=[1-9]*) finding Medium Browsers "$b ($u) download: $tp from $url" "Browser flagged the download as dangerous ($det)" ;; esac
    case "$(lower "$tp")" in *.pkg|*.dmg|*.app|*.command|*.sh|*.scpt|*.terminal|*.zip) case "$url" in http://*) finding Medium Browsers "$b ($u) download over plain HTTP: $url -> $tp" "Executable/installer downloaded over unencrypted HTTP" ;; esac ;; esac
  done
  awk "$AWK_CSV"'NR > 1 { parsecsv($0, f); if (f[5] ~ /^https?:\/\/[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/) print f[1] "\t" f[2] "\t" f[5] }' "$(ds_file History)" | sort -u | head -20 | while IFS="	" read -r u b url; do
    finding Low Browsers "$b ($u) visit: $url" "Browser visit to a bare IP address"
  done
  return 0
}

# ----- modules/Devices.sh -----
# Devices - USB/Thunderbolt/Bluetooth devices (current), mounted volumes, disks; USB history comes from unified logs (UnifiedLogs)
# shellcheck shell=bash
_sp_devices() { # system_profiler text -> CSV rows Bus,Name,VendorID,ProductID,Serial,Manufacturer,Location
  awk -v bus="$1" '
    function q(s){ gsub(/"/,"\"\"",s); return "\"" s "\"" }
    function out(){ if (nm != "" && (vid != "" || pid != "" || ser != "" || man != "")) print q(bus) "," q(nm) "," q(vid) "," q(pid) "," q(ser) "," q(man) "," q(loc); nm = ""; vid = ""; pid = ""; ser = ""; man = ""; loc = "" }
    /:[ \t]*$/ { out(); nm = $0; sub(/^[ \t]+/, "", nm); sub(/:[ \t]*$/, "", nm); next }
    /Vendor ID:/ { v = $0; sub(/.*Vendor ID: */, "", v); vid = v }
    /Product ID:/ { v = $0; sub(/.*Product ID: */, "", v); pid = v }
    /Serial Number:/ { v = $0; sub(/.*Serial Number: */, "", v); ser = v }
    /Manufacturer:/ { v = $0; sub(/.*Manufacturer: */, "", v); man = v }
    /Location ID:/ { v = $0; sub(/.*Location ID: */, "", v); loc = v }
    /Address:/ && bus == "Bluetooth" { v = $0; sub(/.*Address: */, "", v); ser = v }
    END { out() }' "$2"
}
collect_Devices() {
  ds_init Devices Bus Name VendorID ProductID Serial Manufacturer Location
  local dt
  for dt in SPUSBDataType SPUSBHostDataType SPThunderboltDataType SPBluetoothDataType; do
    capture "$dt" 120 system_profiler "$dt"
    case "$dt" in SPUSB*) b=USB ;; SPThunderbolt*) b=Thunderbolt ;; *) b=Bluetooth ;; esac
    _sp_devices "$b" "$(raw_path "$dt")" >> "$(ds_file Devices)"
  done
  capture diskutil_list 60 diskutil list
  capture mount 15 mount
  capture df 15 df -h
  ds_init Volumes Device MountPoint FSType Options
  mount 2>/dev/null | awk '{ dev = $1; mp = $3; o = $0; sub(/^[^(]*\(/, "", o); sub(/\)$/, "", o); split(o, a, ", "); fs = a[1]
    printf "\"%s\",\"%s\",\"%s\",\"%s\"\n", dev, mp, fs, o }' >> "$(ds_file Volumes)"
  grep -E '"/Volumes/' "$(ds_file Volumes)" | grep -v '"apfs"' | while IFS= read -r l; do finding Low Devices "$l" "External / removable volume mounted (includes the collection USB stick)"; done
  ds_init Printers Name Detail
  lpstat -v 2>/dev/null | while IFS= read -r l; do ds_row Printers "$(printf '%s' "$l" | awk '{print $3}' | tr -d ':')" "$l"; done
  return 0
}

# ----- modules/Extensions.sh -----
# Extensions - kernel extensions (loaded + installed), system extensions (DriverKit/Network/Endpoint Security)
# shellcheck shell=bash
collect_Extensions() {
  ds_init LoadedKexts Index Refs Address Size Wired Name Version UUID
  if have kmutil; then
    capture kmutil_showloaded 120 kmutil showloaded --list-only
    awk 'NF >= 7 && $1 ~ /^[0-9]+$/ { name = $6; ver = $7; gsub(/[()]/, "", ver); uuid = $8; gsub(/[<>]/, "", uuid)
      printf "\"%s\",\"%s\",\"%s\",\"%s\",\"%s\",\"%s\",\"%s\",\"%s\"\n", $1, $2, $3, $4, $5, name, ver, uuid }' "$(raw_path kmutil_showloaded)" >> "$(ds_file LoadedKexts)"
  elif have kextstat; then
    capture kextstat 60 kextstat
    awk 'NF >= 7 && $1 ~ /^[0-9]+$/ { ver = $7; gsub(/[()]/, "", ver); printf "\"%s\",\"%s\",\"%s\",\"%s\",\"%s\",\"%s\",\"%s\",\"\"\n", $1, $2, $3, $4, $5, $6, ver }' "$(raw_path kextstat)" >> "$(ds_file LoadedKexts)"
  fi
  awk "$AWK_CSV"'NR > 1 { parsecsv($0, f); if (f[6] !~ /^com\.apple\./ && f[6] != "") print f[6] " " f[7] }' "$(ds_file LoadedKexts)" | while IFS= read -r k; do
    finding Medium Extensions "kext loaded: $k" "Third-party kernel extension loaded (deprecated on modern macOS; verify vendor)"
  done
  ds_init InstalledKexts Path BundleID Version Signing Authority TeamID Modified_UTC
  local f cs
  for f in /Library/Extensions/*.kext /Library/StagedExtensions/Library/Extensions/*.kext /Library/Apple/System/Library/Extensions/*.kext; do
    [ -d "$f" ] || continue
    cs=$(codesign_info "$f")
    ds_row InstalledKexts "$f" "$(plist_raw "$f/Contents/Info.plist" CFBundleIdentifier)" "$(plist_raw "$f/Contents/Info.plist" CFBundleVersion)" "${cs%%|*}" "$(echo "$cs" | cut -d'|' -f2)" "$(echo "$cs" | cut -d'|' -f3)" "$(file_mtime_utc "$f")"
    case "${cs%%|*}" in unsigned|invalid|adhoc) finding High Extensions "$f" "Kernel extension is ${cs%%|*}" ;; esac
  done
  ds_init SystemExtensions Enabled Active TeamID BundleID Version Name State
  if have systemextensionsctl; then
    capture systemextensionsctl_list 60 systemextensionsctl list
    awk -F'\t' '$0 ~ /\[activated|\[terminated|\[enabled|waiting/ { n = split($0, a, "\t"); out = ""; c = 0
        for (i = 1; i <= n; i++) { if (a[i] == "") continue; c++; v = a[i]; gsub(/"/, "\"\"", v); out = out (c > 1 ? "," : "") "\"" v "\"" }
        print out }' "$(raw_path systemextensionsctl_list)" >> "$(ds_file SystemExtensions)"
    grep -E 'activated enabled' "$(raw_path systemextensionsctl_list)" | grep -vi 'com.apple' | while IFS= read -r l; do
      case "$l" in *[Ee]ndpoint*|*security*|*network*|*filter*|*proxy*|*vpn*) finding Low Extensions "$l" "Active third-party system extension (network filter / endpoint security / driver) - verify vendor" ;; esac
    done
  fi
  return 0
}

# ----- modules/Firewall.sh -----
# Firewall - Application Firewall (socketfilterfw) state + app rules, pf state/rules/anchors
# shellcheck shell=bash
collect_Firewall() {
  local s=/usr/libexec/ApplicationFirewall/socketfilterfw v gs
  ds_init AppFirewall Setting Value
  if [ -x "$s" ]; then
    for v in getglobalstate getblockall getallowsigned getstealthmode getloggingmode; do ds_row AppFirewall "$v" "$("$s" --$v 2>&1 | tr '\n' ' ')"; done
    capture socketfilterfw_listapps 60 "$s" --listapps
    ds_init AppRules Application Rule
    awk '/^ALF:|^[0-9]+ :/ { sub(/^[0-9]+ : */, ""); app = $0; next } /\( *(Allow|Block)/ { r = $0; gsub(/^[ \t]+|[()]/, "", r); printf "\"%s\",\"%s\"\n", app, r }' "$(raw_path socketfilterfw_listapps)" >> "$(ds_file AppRules)"
    gs=$("$s" --getglobalstate 2>&1)
    case "$gs" in *disabled*|*"State = 0"*) finding Low Firewall "Application Firewall: $gs" "macOS Application Firewall is off (default on new installs; verify policy)" ;; esac
  else perm_err socketfilterfw "not available"; fi
  if [ -f /Library/Preferences/com.apple.alf.plist ]; then ds_row AppFirewall alf.globalstate "$(plist_raw /Library/Preferences/com.apple.alf.plist globalstate)"; fi
  if have pfctl; then
    if [ "$IS_ROOT" = 1 ]; then
      capture pf_info 30 pfctl -s info
      capture pf_rules 30 pfctl -sr
      capture pf_nat 30 pfctl -sn
      capture pf_anchors 30 pfctl -sA
    else perm_err pfctl "requires root (sudo)"; fi
  fi
  mkdir -p "$CASE/raw/Firewall"
  [ -f /etc/pf.conf ] && cp /etc/pf.conf "$CASE/raw/Firewall/pf.conf.txt" 2>/dev/null
  ds_init PfAnchorFiles Path Modified_UTC
  local f; for f in /etc/pf.anchors/*; do [ -f "$f" ] && ds_row PfAnchorFiles "$f" "$(file_mtime_utc "$f")"; done
  if [ -f "$CASE/raw/Firewall/pf_rules.txt" ] && grep -Eq '^(rdr|nat|pass|block)' "$CASE/raw/Firewall/pf_nat.txt" 2>/dev/null; then
    finding Medium Firewall "pf NAT/redirect rules active" "Packet filter redirection rules present (traffic redirection?)"
  fi
  return 0
}

# ----- modules/InstallHistory.sh -----
# InstallHistory - /Library/Receipts/InstallHistory.plist, softwareupdate history, install.log tail
# shellcheck shell=bash
collect_InstallHistory() {
  ds_init Installs Date_UTC DisplayName DisplayVersion ProcessName PackageIdentifiers
  local f=/Library/Receipts/InstallHistory.plist
  if [ -f "$f" ] && can_read "$f"; then
    plist_dicts_csv "$f" 1 date displayName displayVersion processName packageIdentifiers | sed 's/^"\([0-9-]*\)T\([0-9:]*\)Z"/"\1 \2"/' >> "$(ds_file Installs)"
    tl_from_ds Installs 1 InstallHistory "Software installed" "2+3+4" "=$f"
    awk "$AWK_CSV"'NR > 1 { parsecsv($0, f); if (f[4] != "softwareupdated" && f[4] != "Software Update" && f[4] != "storedownloadd" && f[4] != "appstoreagent" && f[4] != "") print f[1] "\t" f[2] "\t" f[4] }' "$(ds_file Installs)" | while IFS="	" read -r d n p; do
      case "$d" in "$(date -u +%Y-%m)"*) finding Low InstallHistory "$d UTC: $n via $p" "Package installed this month outside App Store / Software Update" ;; esac
    done
  fi
  capture softwareupdate_history 60 softwareupdate --history --all
  return 0
}

# ----- modules/MemoryCapture.sh -----
# MemoryCapture - volatile memory state; optional full RAM capture with a user-supplied tool (Intel only)
# shellcheck shell=bash
collect_MemoryCapture() {
  local arch memb swp hib
  arch=$(uname -m); memb=$(sysctl -n hw.memsize 2>/dev/null)
  ds_init Volatile Item Value
  ds_row Volatile Architecture "$arch"
  ds_row Volatile PhysicalMemoryBytes "$memb"
  swp=$(sysctl -n vm.swapusage 2>/dev/null); ds_row Volatile SwapUsage "$swp"
  ds_row Volatile VMCompressor "$(sysctl -n vm.compressor_mode 2>/dev/null)"
  hib=$(pmset -g 2>/dev/null | awk '/hibernatemode/{print $2}'); ds_row Volatile HibernateMode "$hib"
  ds_row Volatile BootArgs "$(nvram boot-args 2>/dev/null | cut -f2-)"
  ds_row Volatile KernBootArgs "$(sysctl -n kern.bootargs 2>/dev/null)"
  ds_row Volatile CapturedAtUTC "$(date -u '+%Y-%m-%d %H:%M:%S')"
  capture vm_stat 30 vm_stat
  capture top_by_memory 60 top -l 1 -o mem -n 60
  capture pmset 20 pmset -g
  if [ "$QUICK" != 1 ]; then capture lsof_all_open_files 300 lsof -nP; fi
  local ba; ba="$(nvram boot-args 2>/dev/null) $(sysctl -n kern.bootargs 2>/dev/null)"
  case "$ba" in *amfi_get_out_of_my_way*|*cs_enforcement_disable*|*amfi=0x*|*amfi_allow_any_signature*) finding High MemoryCapture "boot-args: $ba" "Boot arguments weaken code-signing / AMFI enforcement" ;; esac
  case "$ba" in *debug=*|*keepsyms*|*-v*) finding Low MemoryCapture "boot-args: $ba" "Non-default debug boot arguments" ;; esac

  ds_init SwapFiles Path SizeBytes Modified_UTC
  local f s
  for f in /private/var/vm/* ; do [ -e "$f" ] || continue; s=$(file_stat "$f")
    ds_row SwapFiles "$f" "$(echo "$s" | cut -d'|' -f4)" "$(epoch_to_utc "${s%%|*}")"; done

  ds_init Acquisition Tool Path ToolSHA256 Status Image ImageSHA256 Note
  if [ "$OPT_CAPMEM" != 1 ]; then
    ds_row Acquisition "-" "-" "" "NotRequested" "" "" "Use --capture-memory with a tool in tools/ (Intel only)"; return 0
  fi
  if [ "$arch" = arm64 ]; then
    ds_row Acquisition "-" "-" "" "NotPossible" "" "" "Apple Silicon: no supported method for full physical RAM acquisition on a live system (kernel memory is protected; no third-party kexts can map physical memory). Volatile data above + process/network collectors are the substitute."
    log_msg WARN "Full RAM capture is not possible on Apple Silicon - volatile snapshot only"; return 0
  fi
  local tool=""
  for f in "$TOOLS_DIR/osxpmem.app/osxpmem" "$TOOLS_DIR/osxpmem" "$TOOLS_DIR/memcapture"; do [ -x "$f" ] && { tool="$f"; break; }; done
  if [ -z "$tool" ]; then
    ds_row Acquisition "-" "$TOOLS_DIR" "" "NoTool" "" "" "No osxpmem / memcapture executable found in tools/. Nothing bundled."
    log_msg WARN "--capture-memory: no tool in $TOOLS_DIR"; return 0
  fi
  [ "$IS_ROOT" = 1 ] || { ds_row Acquisition "$(basename "$tool")" "$tool" "" "NeedsRoot" "" "" "Run with sudo"; return 0; }
  local free need img th rc
  free=$(df -k "$CASE" | awk 'NR==2{print $4*1024}')
  need=$(awk -v m="$memb" 'BEGIN{printf "%.0f", m*1.1}')
  th=$(sha256_file "$tool")
  if [ -n "$free" ] && [ -n "$memb" ] && [ "$(awk -v a="$free" -v b="$need" 'BEGIN{print (a<b)?1:0}')" = 1 ]; then
    ds_row Acquisition "$(basename "$tool")" "$tool" "$th" "SkippedNoSpace" "" "" "Free $free bytes < 1.1 x RAM ($need)"; return 0
  fi
  mkdir -p "$CASE/memory"; img="$CASE/memory/${HOSTNAME_S}_mem.aff4"
  log_msg INFO "Memory capture with $tool (sha256 $th) -> $img"
  with_timeout 10800 "$tool" -o "$img" > "$CASE/memory/acquisition_console.txt" 2>&1; rc=$?
  if [ $rc -eq 0 ] && [ -s "$img" ]; then ds_row Acquisition "$(basename "$tool")" "$tool" "$th" "OK" "$img" "$(sha256_file "$img")" ""
  else ds_row Acquisition "$(basename "$tool")" "$tool" "$th" "Failed rc=$rc" "$img" "" "osxpmem relies on a kext and generally fails on macOS 11+ with SIP; see memory/acquisition_console.txt"; fi
}

# ----- modules/Network.sh -----
# Network - sockets with owning process, listeners, interfaces, routes, ARP, DNS, hosts, proxies, known Wi-Fi
# shellcheck shell=bash
collect_Network() {
  local t="$STATE/tmp/net.$$"
  ds_init Connections Proto Local Remote State PID Process User Path
  ps -axo pid=,comm= > "$t.ps" 2>/dev/null || ps -eo pid=,comm= > "$t.ps"
  if have lsof; then
    with_timeout 120 lsof -nP -i -FpcLftPnT > "$t.lsof" 2>"$t.err"
    [ -s "$t.err" ] && is_perm_msg "$(cat "$t.err")" && perm_err "lsof -i" "$(head -c 300 "$t.err")"
    awk "
      FILENAME == ARGV[1] { p = \$1; \$1 = \"\"; sub(/^ +/, \"\"); path[p] = \$0; next }
      function q(s) { gsub(/\"/, \"\\\"\\\"\", s); return \"\\\"\" s \"\\\"\" }
      function emit() { if (n == \"\") return; split(n, a, \"->\"); print q(P) \",\" q(a[1]) \",\" q(a[2]) \",\" q(T) \",\" q(pid) \",\" q(c) \",\" q(L) \",\" q(path[pid]); n = \"\"; T = \"\" }
      /^p/ { emit(); pid = substr(\$0, 2); next }
      /^c/ { c = substr(\$0, 2); next }
      /^L/ { L = substr(\$0, 2); next }
      /^f/ { emit(); next }
      /^P/ { P = substr(\$0, 2); next }
      /^n/ { n = substr(\$0, 2); next }
      /^TST=/ { T = substr(\$0, 5); next }
      END { emit() }" "$t.ps" "$t.lsof" >> "$(ds_file Connections)"
  else perm_err lsof "lsof not available"; fi
  { head -1 "$(ds_file Connections)"; grep '"LISTEN"' "$(ds_file Connections)"; awk -F'","' '$1=="\"UDP" && $3=="" ' "$(ds_file Connections)"; } > "$(ds_file Listening)"

  # heuristics on sockets
  awk "$AWK_CSV"'NR > 1 { parsecsv($0, f); print f[1] "\t" f[2] "\t" f[3] "\t" f[4] "\t" f[5] "\t" f[6] "\t" f[8] }' "$(ds_file Connections)" > "$t.c"
  local _pr lo re st pid cm pa base port
  while IFS="	" read -r _pr lo re st pid cm pa; do
    base=$(basename "${pa:-$cm}")
    if [ -n "$re" ] && [ "$st" = ESTABLISHED ]; then
      case "$base" in sh|bash|zsh|dash|osascript|python*|perl*|ruby|nc|ncat|socat|curl|wget|telnet)
        case "$re" in 127.0.0.1:*|\[::1\]:*) ;; *) finding Medium Network "$base (pid $pid) -> $re" "Shell/scripting interpreter or network utility with an established outbound connection" ;; esac ;;
      esac
      port="${re##*:}"
      case "$port" in 4444|1337|31337|6666|6667|6697|5555|12345|9001|9050|9150|8888) finding Medium Network "$cm (pid $pid) -> $re" "Connection to a port commonly used by C2, IRC, Tor or reverse shells" ;; esac
    fi
    if [ "$st" = LISTEN ]; then
      case "$lo" in \*:*|0.0.0.0:*|\[::\]:*)
        if [ -n "$pa" ] && ! is_apple_path "$pa"; then finding Low Network "$cm (pid $pid) listening on $lo" "Non-Apple process listening on all interfaces"; fi ;; esac
      port="${lo##*:}"
      case "$port" in 4444|1337|31337|5555|12345|9001) finding Medium Network "$cm (pid $pid) listening on $lo" "Listener on a port commonly used by backdoors" ;; esac
    fi
  done < "$t.c"

  capture ifconfig 30 ifconfig -a
  capture routes 30 netstat -rn
  capture arp 30 arp -an
  capture netstat_all 60 netstat -anv
  capture dns_scutil 30 scutil --dns
  capture proxy_scutil 30 scutil --proxy
  capture network_services 30 networksetup -listallnetworkservices
  capture hardware_ports 30 networksetup -listallhardwareports
  capture resolv_conf 10 cat /etc/resolv.conf
  ds_init Interfaces Interface Status IPv4 IPv6 MAC
  ifconfig -a 2>/dev/null | awk '
    function q(s){ gsub(/"/,"\"\"",s); return "\"" s "\"" }
    function out(){ if (i != "") print q(i) "," q(st) "," q(v4) "," q(v6) "," q(mac) }
    /^[a-z0-9]+:/ { out(); i = $1; sub(/:$/, "", i); st = ""; v4 = ""; v6 = ""; mac = ""; next }
    $1 == "inet" { v4 = v4 (v4 == "" ? "" : " ") $2 } $1 == "inet6" { v6 = v6 (v6 == "" ? "" : " ") $2 }
    $1 == "ether" { mac = $2 } $1 == "status:" { st = $2 } END { out() }' >> "$(ds_file Interfaces)"
  ds_init ARP IP MAC Interface
  arp -an 2>/dev/null | awk '{ ip = $2; gsub(/[()]/, "", ip); printf "\"%s\",\"%s\",\"%s\"\n", ip, $4, $6 }' >> "$(ds_file ARP)"
  ds_init DNSServers Resolver Nameserver
  scutil --dns 2>/dev/null | awk '/^resolver/{r=$0} /nameserver\[/{ printf "\"%s\",\"%s\"\n", r, $3 }' | sort -u >> "$(ds_file DNSServers)"

  ds_init Hosts IP Names
  if [ -r /etc/hosts ]; then
    cp /etc/hosts "$CASE/raw/Network/hosts.txt" 2>/dev/null
    local ip names
    grep -v '^[[:space:]]*#' /etc/hosts | grep -v '^[[:space:]]*$' | while read -r ip names; do
      names="${names%%#*}"; ds_row Hosts "$ip" "$names"
      case "$ip $names" in "127.0.0.1 localhost"|"255.255.255.255 broadcasthost"|"::1 localhost"|"fe80::1%lo0 localhost") ;;
        *) finding Medium Network "hosts: $ip $names" "Custom /etc/hosts entry (redirection / blocking of security updates?)" ;; esac
    done
  fi

  ds_init Proxy Key Value
  scutil --proxy 2>/dev/null | awk -F' : ' 'NF==2 { k=$1; gsub(/^ +/,"",k); printf "\"%s\",\"%s\"\n", k, $2 }' >> "$(ds_file Proxy)"
  local pe; pe=$(grep -E '"(HTTPEnable|HTTPSEnable|SOCKSEnable|ProxyAutoConfigEnable)","1"' "$(ds_file Proxy)" | tr '\n' ' ')
  [ -n "$pe" ] && finding Medium Network "System proxy: $pe" "System-wide proxy/PAC/SOCKS is configured (possible traffic interception)"

  ds_init WifiKnownNetworks SSID AddedAt_UTC JoinedByUserAt_UTC LastJoined_UTC
  local wk=/Library/Preferences/com.apple.wifi.known-networks.plist
  if [ -e "$wk" ] && can_read "$wk"; then
    plist_xml "$wk" | awk '
      function q(s){ gsub(/"/,"\"\"",s); return "\"" s "\"" }
      function iso(s){ sub(/T/, " ", s); sub(/Z$/, "", s); return s }
      { l = $0; sub(/^[ \t]+/, "", l) }
      l ~ /^<dict>/ { d++; next } l ~ /^<\/dict>/ { if (d == 2 && ssid != "") print q(ssid) "," q(A["AddedAt"]) "," q(A["JoinedByUserAt"]) "," q(A["JoinedBySystemAt"]); if (d == 2) { ssid = ""; delete A } d--; next }
      l ~ /^<key>/ { k = l; sub(/^<key>/, "", k); sub(/<\/key>.*/, "", k); if (d == 1 && k ~ /^wifi\.network\.ssid\./) { ssid = substr(k, 19) } next }
      l ~ /^<date>/ && d == 2 { v = l; sub(/^<date>/, "", v); sub(/<\/date>.*/, "", v); A[k] = iso(v) }' >> "$(ds_file WifiKnownNetworks)"
    tl_from_ds WifiKnownNetworks 2 Network "Wi-Fi network added" 1 "=$wk"
  fi
  rm -f "$t".*
}

# ----- modules/Persistence.sh -----
# Persistence - launchd agents/daemons (all scopes, Label/Program/schedule + code signature), cron, periodic, at,
# emond, login/logout hooks, Background Task Management (sfltool dumpbtm), StartupItems, shell init files,
# authorization plugins, folder actions, re-opened apps
# shellcheck shell=bash

_lp_args() { # JSON array text -> space-joined arguments (display only)
  printf '%s' "$1" | sed -e 's/^\["//' -e 's/"\]$//' -e 's/","/ /g' -e 's/\\"/"/g'
}
_lp_first() { printf '%s' "$1" | sed -e 's/^\["//' -e 's/",.*//' -e 's/"\]$//' -e 's/\\"/"/g'; }

_launch_item() { # scope user plistpath
  local scope="$1" user="$2" f="$3" label prog argsj args runl keep sint scal watch dis uname exe ex cs sig auth team st own mt h envj
  label=$(plist_raw "$f" Label); prog=$(plist_raw "$f" Program); argsj=$(plist_json "$f" ProgramArguments)
  args=$(_lp_args "$argsj")
  exe="$prog"; [ -n "$exe" ] || exe=$(_lp_first "$argsj")
  if [ "$scope" = System ]; then
    ds_row LaunchItems "$scope" "$user" "$f" "$label" "$prog" "$args" "" "" "" "" "" "" "" "$exe" "" "SSV" "" "" "" "" ""
    return
  fi
  runl=$(plist_raw "$f" RunAtLoad); keep=$(plist_json "$f" KeepAlive); sint=$(plist_raw "$f" StartInterval)
  scal=$(plist_json "$f" StartCalendarInterval); watch=$(plist_json "$f" WatchPaths); dis=$(plist_raw "$f" Disabled); uname=$(plist_raw "$f" UserName)
  envj=$(plist_json "$f" EnvironmentVariables)
  ex=no; [ -n "$exe" ] && [ -e "$exe" ] && ex=yes
  cs=$(codesign_info "$exe"); sig="${cs%%|*}"; cs="${cs#*|}"; auth="${cs%%|*}"; team="${cs#*|}"
  st=$(file_stat "$f"); own=$(echo "$st" | cut -d'|' -f3); mt=$(epoch_to_utc "${st%%|*}")
  [ "$QUICK" = 1 ] || h=$(sha256_file "$f")
  ds_row LaunchItems "$scope" "$user" "$f" "$label" "$prog" "$args" "$runl" "$keep" "$sint" "$scal" "$watch" "$dis" "$uname" "$exe" "$ex" "$sig" "$auth" "$team" "$own" "$mt" "$h"
  tl_add "$mt" Persistence "launchd plist modified" "$scope: $label -> $exe" "$f"
  local item="$f ($label)"
  if [ -n "$exe" ] && is_suspicious_path "$exe"; then finding High Persistence "$item -> $exe" "launchd job runs a program from a temporary, shared or hidden location"; fi
  if is_suspicious_cmd "$args"; then finding High Persistence "$item: $args" "launchd job command line looks like download-and-execute / encoded / reverse-shell"; fi
  case "$(basename "$exe" 2>/dev/null)" in sh|bash|zsh|osascript|python*|perl*|ruby|curl|nc|node)
    finding Medium Persistence "$item: $args" "launchd job launches a shell or scripting interpreter" ;; esac
  case "$envj" in *DYLD_INSERT_LIBRARIES*|*DYLD_LIBRARY_PATH*) finding High Persistence "$item env=$envj" "launchd job injects dylibs via DYLD_* environment variables" ;; esac
  case "$sig" in
    missing) [ -n "$exe" ] && finding Medium Persistence "$item -> $exe" "launchd program does not exist (orphan or deleted payload)" ;;
    unsigned|invalid) finding Medium Persistence "$item -> $exe" "launchd program is $sig" ;;
    adhoc) finding Low Persistence "$item -> $exe" "launchd program is ad-hoc signed" ;;
  esac
  local base; base=$(basename "$f" .plist)
  [ -n "$label" ] && [ "$base" != "$label" ] && finding Low Persistence "$f (Label=$label)" "plist file name does not match its Label"
  if [ -n "${st%%|*}" ] && [ $(( $(epoch_now) - ${st%%|*} )) -lt 1209600 ] 2>/dev/null; then finding Low Persistence "$item" "launchd plist created/modified in the last 14 days ($mt UTC)"; fi
  case "$scope" in User*) case "$f" in */LaunchDaemons/*) finding Medium Persistence "$f" "LaunchDaemons folder inside a user home (non-standard)" ;; esac ;; esac
  [ "$own" != root ] && [ "$scope" = Library ] && finding Medium Persistence "$f owner=$own" "System-wide launchd plist not owned by root (writable by a user?)"
}

collect_Persistence() {
  ds_init LaunchItems Scope User Plist Label Program ProgramArguments RunAtLoad KeepAlive StartInterval StartCalendarInterval WatchPaths Disabled UserName Executable ExecExists Signing Authority TeamID PlistOwner PlistModified_UTC PlistSHA256
  local d f u home
  for d in /Library/LaunchAgents /Library/LaunchDaemons; do
    [ -d "$d" ] || continue; can_read "$d" || continue
    for f in "$d"/*.plist; do [ -f "$f" ] && _launch_item Library "" "$f"; done
  done
  list_user_homes > "$STATE/tmp/homes.txt"
  while IFS="	" read -r u home; do
    for d in "$home/Library/LaunchAgents" "$home/Library/LaunchDaemons"; do
      [ -d "$d" ] || continue; can_read "$d" "$d (user $u)" || continue
      for f in "$d"/*.plist; do [ -f "$f" ] && _launch_item "User" "$u" "$f"; done
    done
  done < "$STATE/tmp/homes.txt"
  for f in /Applications/*.app/Contents/Library/LaunchAgents/*.plist /Applications/*.app/Contents/Library/LaunchDaemons/*.plist; do
    [ -f "$f" ] && _launch_item AppBundle "" "$f"
  done
  for d in /System/Library/LaunchAgents /System/Library/LaunchDaemons /Library/Apple/System/Library/LaunchDaemons /Library/Apple/System/Library/LaunchAgents; do
    [ -d "$d" ] || continue
    for f in "$d"/*.plist; do [ -f "$f" ] && _launch_item System "" "$f"; done
  done
  capture launchctl_list_system 60 launchctl list
  capture launchctl_print_disabled_system 60 launchctl print-disabled system
  local cu cuid; cu=$(console_user); cuid=$(id -u "$cu" 2>/dev/null)
  if [ -n "$cuid" ] && [ "$cuid" != 0 ] && [ "$IS_MAC" = 1 ]; then
    capture "launchctl_list_gui_$cu" 60 launchctl asuser "$cuid" launchctl list
    capture "launchctl_print_disabled_gui_$cu" 60 launchctl print-disabled "gui/$cuid"
  fi

  # ---- cron / at / periodic
  ds_init Cron User Source Line
  local l
  for f in /usr/lib/cron/tabs/* /private/var/at/tabs/*; do
    [ -f "$f" ] || continue; can_read "$f" || continue
    grep -v '^[[:space:]]*#' "$f" | grep -v '^[[:space:]]*$' | while IFS= read -r l; do ds_row Cron "$(basename "$f")" "$f" "$l"
      finding Medium Persistence "crontab $(basename "$f"): $l" "User crontab entry"; is_suspicious_cmd "$l" && finding High Persistence "crontab $(basename "$f"): $l" "Suspicious cron command"; done
  done
  if [ -d /usr/lib/cron/tabs ] && ! ls /usr/lib/cron/tabs >/dev/null 2>&1; then perm_err /usr/lib/cron/tabs "not readable (needs root/FDA)"; fi
  if [ -f /etc/crontab ]; then grep -v '^[[:space:]]*#' /etc/crontab | grep -v '^[[:space:]]*$' | while IFS= read -r l; do ds_row Cron system /etc/crontab "$l"; finding Medium Persistence "/etc/crontab: $l" "System crontab entry (not used by default on macOS)"; done; fi
  ds_init AtJobs File Modified_UTC Command
  for f in /usr/lib/cron/jobs/* /private/var/at/jobs/*; do
    [ -f "$f" ] || continue; case "$(basename "$f")" in .lockfile|.SEQ) continue ;; esac
    ds_row AtJobs "$f" "$(file_mtime_utc "$f")" "$(tail -3 "$f" 2>/dev/null | tr '\n' ' ')"
    finding Medium Persistence "$f" "Pending at(1) job"
  done
  capture atq 10 atq
  ds_init Periodic Path Modified_UTC SHA256 Default
  local def=" daily/110.clean-tmps daily/130.clean-msgs daily/140.clean-rwho daily/199.rotate-fax daily/310.accounting daily/400.status-disks daily/420.status-network daily/430.status-rwho daily/999.local weekly/320.whatis weekly/999.local monthly/199.rotate-fax monthly/200.accounting monthly/999.local "
  for f in /etc/periodic/daily/* /etc/periodic/weekly/* /etc/periodic/monthly/* /usr/local/etc/periodic/*/* /etc/daily.local /etc/weekly.local /etc/monthly.local /etc/periodic.conf /etc/periodic.conf.local; do
    [ -f "$f" ] || continue
    local rel="${f#/etc/periodic/}" isdef=no
    case "$def" in *" $rel "*) isdef=yes ;; esac
    ds_row Periodic "$f" "$(file_mtime_utc "$f")" "$( [ "$QUICK" = 1 ] || sha256_file "$f")" "$isdef"
    [ $isdef = no ] && finding Medium Persistence "$f" "Non-default periodic script/config (runs as root daily/weekly/monthly)"
  done

  # ---- emond (removed in macOS 13 but check), hooks, StartupItems, legacy files
  ds_init OtherPersistence Type Path Detail Modified_UTC
  for f in /etc/emond.d/rules/* /private/var/db/emondClients/*; do
    [ -e "$f" ] || continue; ds_row OtherPersistence emond "$f" "" "$(file_mtime_utc "$f")"
    [ "$(basename "$f")" = SampleRules.plist ] || finding High Persistence "$f" "emond rule/client present (event monitor persistence)"
  done
  local lwp k v
  for lwp in /var/root/Library/Preferences/com.apple.loginwindow.plist /Library/Preferences/com.apple.loginwindow.plist; do
    [ -f "$lwp" ] || continue
    for k in LoginHook LogoutHook; do v=$(plist_raw "$lwp" "$k"); [ -n "$v" ] && { ds_row OtherPersistence "$k" "$lwp" "$v" "$(file_mtime_utc "$lwp")"; finding High Persistence "$k=$v ($lwp)" "Login/logout hook configured (deprecated mechanism, runs as root)"; }; done
  done
  while IFS="	" read -r u home; do
    lwp="$home/Library/Preferences/com.apple.loginwindow.plist"
    [ -f "$lwp" ] && for k in LoginHook LogoutHook; do v=$(plist_raw "$lwp" "$k"); [ -n "$v" ] && { ds_row OtherPersistence "$k" "$lwp" "$v" ""; finding High Persistence "$k=$v ($u)" "Login/logout hook configured"; }; done
    for f in "$home"/Library/Preferences/ByHost/com.apple.loginwindow.*.plist; do
      [ -f "$f" ] || continue; v=$(plist_json "$f" TALAppsToRelaunchAtLogin | grep -o '"BundleID":"[^"]*"' | cut -d'"' -f4 | tr '\n' ' ')
      [ -n "$v" ] && ds_row OtherPersistence ReopenAtLogin "$f" "$v" "$(file_mtime_utc "$f")"
    done
    for d in "$home/Library/Scripts/Folder Action Scripts" "$home/Library/Workflows/Applications/Folder Actions"; do
      [ -d "$d" ] || continue
      for f in "$d"/*; do [ -e "$f" ] || continue; ds_row OtherPersistence FolderAction "$f" "$u" "$(file_mtime_utc "$f")"; finding Medium Persistence "$f" "Folder Action script/workflow (runs when files land in a watched folder)"; done
    done
  done < "$STATE/tmp/homes.txt"
  for f in /Library/StartupItems/* /System/Library/StartupItems/*; do [ -e "$f" ] || continue; ds_row OtherPersistence StartupItem "$f" "" "$(file_mtime_utc "$f")"; finding Medium Persistence "$f" "Legacy StartupItem present"; done
  for f in /etc/rc.common /etc/rc.local /etc/launchd.conf /private/etc/launchd.conf /etc/rc.shutdown.local; do
    [ -f "$f" ] || continue; ds_row OtherPersistence LegacyRC "$f" "$(head -c 300 "$f" | tr '\n' ' ')" "$(file_mtime_utc "$f")"
    case "$f" in *launchd.conf|*rc.local|*rc.shutdown.local) finding High Persistence "$f" "Legacy startup file present (not used by modern macOS; possible persistence attempt)" ;; esac
  done

  # ---- Background Task Management (macOS 13+): login items, SMAppService, legacy agents/daemons with developer info
  ds_init BackgroundItems UID Name Type Disposition Developer TeamID Identifier URL ExecutablePath ParentIdentifier
  if have sfltool; then
    if [ "$IS_ROOT" = 1 ]; then
      capture sfltool_dumpbtm 120 sfltool dumpbtm
      awk '
        function q(s){ gsub(/"/,"\"\"",s); return "\"" s "\"" }
        function out(){ if (have) print q(uid) "," q(V["Name"]) "," q(V["Type"]) "," q(V["Disposition"]) "," q(V["Developer Name"]) "," q(V["Team Identifier"]) "," q(V["Identifier"]) "," q(V["URL"]) "," q(V["Executable Path"]) "," q(V["Parent Identifier"]); have = 0; delete V }
        /Records for UID/ { out(); uid = $0; sub(/.*Records for UID /, "", uid); sub(/ .*/, "", uid); next }
        /^[ \t]*#[0-9]+:/ { out(); have = 1; next }
        have && /:/ { k = $0; sub(/^[ \t]+/, "", k); v = k; sub(/:.*/, "", k); sub(/^[^:]*: ?/, "", v); if (!(k in V)) V[k] = v }
        END { out() }' "$(raw_path sfltool_dumpbtm)" >> "$(ds_file BackgroundItems)"
      awk "$AWK_CSV"'NR > 1 { parsecsv($0, f); print f[2] "\t" f[3] "\t" f[4] "\t" f[6] "\t" f[9] }' "$(ds_file BackgroundItems)" | while IFS="	" read -r n ty di tm ep; do
        case "$di" in *enabled*) ;; *) continue ;; esac
        [ -n "$ep" ] && is_suspicious_path "$ep" && finding High Persistence "BTM: $n -> $ep" "Enabled background item runs from a temporary/shared/hidden location"
        if [ -z "$tm" ] || [ "$tm" = "(null)" ]; then case "$ep" in /System/*|/usr/*|"") ;; *) finding Medium Persistence "BTM: $n ($ty) -> $ep" "Enabled background item without a developer Team ID" ;; esac; fi
      done
      for f in /private/var/db/com.apple.backgroundtaskmanagement/BackgroundItems-v*.btm; do [ -f "$f" ] || continue
        mkdir -p "$CASE/raw/Persistence/btm"; cp -p "$f" "$CASE/raw/Persistence/btm/" 2>/dev/null || perm_err "$f" "copy failed"; done
    else perm_err "sfltool dumpbtm" "requires root (sudo)"; fi
  fi

  # ---- shell init files
  ds_init ShellInitFiles User Path Modified_UTC SHA256 SuspiciousLines
  _shinit() { local u="$1" f="$2" s
    [ -f "$f" ] || return 0; can_read "$f" || return 0
    s=$(grep -Ei "$SUSP_CMD_RE|DYLD_INSERT_LIBRARIES|alias (sudo|ssh|ls)=" "$f" 2>/dev/null | head -5 | tr '\n' ' ')
    ds_row ShellInitFiles "$u" "$f" "$(file_mtime_utc "$f")" "$( [ "$QUICK" = 1 ] || sha256_file "$f")" "$s"
    [ -n "$s" ] && finding Medium Persistence "$f: $s" "Suspicious command in shell startup file (runs at every shell launch)"
    return 0; }
  for f in /etc/zshrc /etc/zprofile /etc/zshenv /etc/zlogin /etc/profile /etc/bashrc; do _shinit system "$f"; done
  while IFS="	" read -r u home; do
    for f in .zshrc .zprofile .zshenv .zlogin .zlogout .bash_profile .bashrc .profile .bash_login .config/fish/config.fish; do _shinit "$u" "$home/$f"; done
  done < "$STATE/tmp/homes.txt"

  # ---- authorization plugins
  ds_init AuthPlugins Path Signing Authority TeamID Modified_UTC
  for f in /Library/Security/SecurityAgentPlugins/*; do
    [ -e "$f" ] || continue; local cs; cs=$(codesign_info "$f")
    ds_row AuthPlugins "$f" "${cs%%|*}" "$(echo "$cs" | cut -d'|' -f2)" "$(echo "$cs" | cut -d'|' -f3)" "$(file_mtime_utc "$f")"
    finding Medium Persistence "$f ($(echo "$cs" | cut -d'|' -f2))" "Third-party authorization (SecurityAgent) plugin - runs in the login process"
  done
  if have security; then
    capture authorizationdb_login_console 30 security authorizationdb read system.login.console
    ds_init AuthMechanisms Mechanism ThirdParty
    grep '<string>' "$(raw_path authorizationdb_login_console)" 2>/dev/null | sed 's/.*<string>\(.*\)<\/string>.*/\1/' | grep ':' | while IFS= read -r l; do
      local pl="${l%%:*}" tp=no
      [ -e "/Library/Security/SecurityAgentPlugins/$pl.bundle" ] && tp=yes
      ds_row AuthMechanisms "$l" "$tp"
      [ $tp = yes ] && finding Medium Persistence "system.login.console mechanism $l" "Login authorization chain uses a third-party plugin"
    done
  fi
  return 0
}

# ----- modules/Processes.sh -----
# Processes - running processes with parent, start time, path, command line, code signature, SHA256
# shellcheck shell=bash
collect_Processes() {
  local t="$STATE/tmp/proc.$$"
  ps -axo pid=,ppid=,uid=,user=,lstart= > "$t.1" 2>/dev/null
  ps -axo pid=,comm= > "$t.2" 2>/dev/null
  ps -axww -o pid=,command= > "$t.3" 2>/dev/null
  [ -s "$t.1" ] || { ps -eo pid=,ppid=,uid=,user=,lstart= > "$t.1" 2>/dev/null; ps -eo pid=,comm= > "$t.2"; ps -eww -o pid=,args= > "$t.3"; }
  mkdir -p "$CASE/raw/Processes"; cp "$t.3" "$CASE/raw/Processes/ps_command_lines.txt" 2>/dev/null
  # join -> pid \t ppid \t uid \t user \t startUTC \t path \t cmdline
  awk -v off="$LOCAL_OFF" "$AWK_TIME"'
    FILENAME == ARGV[1] { p = $1; $1 = ""; sub(/^ +/, ""); comm[p] = $0; next }
    FILENAME == ARGV[2] { p = $1; $1 = ""; sub(/^ +/, ""); cmd[p] = $0; next }
    { p = $1; st = ""
      if (NF >= 9) { st = sprintf("%04d-%02d-%02d %s", $9, mon($6), $7, $8); st = loc2utc(st, off) }
      printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", p, $2, $3, $4, st, comm[p], cmd[p] }' "$t.2" "$t.3" "$t.1" > "$t.j"
  ds_init Processes PID PPID UID User Started_UTC Path Signing Authority TeamID SHA256 CommandLine
  local pid ppid uid user st path cmd cs sig auth team h pname base
  while IFS="	" read -r pid ppid uid user st path cmd; do
    [ "$pid" = "$$" ] && continue
    sig=""; auth=""; team=""; h=""
    case "$path" in
      /*) cs=$(codesign_info "$path"); sig="${cs%%|*}"; cs="${cs#*|}"; auth="${cs%%|*}"; team="${cs#*|}"
          if [ "$QUICK" != 1 ] && [ -f "$path" ]; then h=$(grep -F -m1 "$path	" "$STATE/tmp/proc_hash.tsv" 2>/dev/null | cut -f2)
            [ -n "$h" ] || { h=$(sha256_file "$path"); printf '%s\t%s\n' "$path" "$h" >> "$STATE/tmp/proc_hash.tsv"; }; fi ;;
    esac
    ds_row Processes "$pid" "$ppid" "$uid" "$user" "$st" "$path" "$sig" "$auth" "$team" "$h" "$cmd"
    tl_add "$st" Process "Process start" "$path (pid $pid, user $user)" "$cmd"
    case "$path" in /*)
      if [ "$sig" = missing ]; then finding High Processes "$path (pid $pid)" "Running process whose executable no longer exists on disk"; fi
      if is_suspicious_path "$path"; then
        case "$sig" in unsigned|adhoc|invalid) finding High Processes "$path (pid $pid)" "Unsigned/ad-hoc process running from a user-writable or hidden location" ;;
          *) finding Medium Processes "$path (pid $pid)" "Process running from a user-writable, temporary or hidden location" ;; esac
      else
        case "$sig" in unsigned|invalid) is_apple_path "$path" || finding Medium Processes "$path (pid $pid)" "Process binary is $sig" ;;
          adhoc) is_apple_path "$path" || finding Low Processes "$path (pid $pid)" "Process binary is ad-hoc signed (no developer identity)" ;; esac
      fi ;;
    esac
    is_suspicious_cmd "$cmd" && finding High Processes "pid $pid: $cmd" "Suspicious command line (download-and-execute, encoded payload, reverse shell, keychain or security-control tampering)"
    base=$(basename "$path" 2>/dev/null)
    case "$base" in sh|bash|zsh|dash|ksh|tcsh|osascript|python*|perl*|ruby|curl|nc|ncat|socat)
      pname=$(awk -F'\t' -v p="$ppid" '$1 == p { print $6; exit }' "$t.j")
      case "$pname" in *"Microsoft Word"*|*"Microsoft Excel"*|*"Microsoft PowerPoint"*|*"Microsoft Outlook"*|*Safari*|*"Google Chrome"*|*firefox*|*/Mail.app/*|*Preview*|*Pages*|*Numbers*|*Keynote*|*"Adobe Acrobat"*|*Slack*|*Teams*|*zoom.us*)
        finding High Processes "$base (pid $pid) <- $pname" "Office/browser/messaging app spawned a shell or scripting interpreter" ;; esac ;;
    esac
  done < "$t.j"
  rm -f "$t".*
}

# ----- modules/Profiles.sh -----
# Profiles - configuration profiles, MDM enrollment, managed preferences
# shellcheck shell=bash
collect_Profiles() {
  ds_init Profiles Scope Identifier Name Organization InstallDate PayloadTypes
  if have profiles; then
    capture enrollment_status 30 profiles status -type enrollment
    if [ "$IS_ROOT" = 1 ]; then
      capture profiles_show_all 60 profiles show -all
      capture profiles_list_all 60 profiles list -all
      awk '
        function q(s){ gsub(/"/,"\"\"",s); return "\"" s "\"" }
        function out(){ if (id != "") print q(sc) "," q(id) "," q(nm) "," q(org) "," q(dt) "," q(pt); id = ""; nm = ""; org = ""; dt = ""; pt = "" }
        /attribute: profileIdentifier:/ { out(); id = $0; sub(/.*profileIdentifier: */, "", id); sc = ($0 ~ /_computerlevel/) ? "Computer" : "User" }
        /attribute: name:/ { nm = $0; sub(/.*attribute: name: */, "", nm) }
        /attribute: organization:/ { org = $0; sub(/.*attribute: organization: */, "", org) }
        /attribute: installationDate:/ { dt = $0; sub(/.*installationDate: */, "", dt) }
        /payload\[[0-9]+\] type *=/ { t = $0; sub(/.*type *= */, "", t); pt = pt (pt == "" ? "" : "; ") t }
        END { out() }' "$(raw_path profiles_show_all)" >> "$(ds_file Profiles)"
    else perm_err "profiles show -all" "requires root (sudo)"; fi
  fi
  awk "$AWK_CSV"'NR > 1 { parsecsv($0, f); print f[2] "\t" f[3] "\t" f[4] "\t" f[6] }' "$(ds_file Profiles)" | while IFS="	" read -r id nm org pt; do
    case "$pt" in *com.apple.security.root*|*com.apple.security.pkcs1*|*com.apple.security.pem*) finding Medium Profiles "$nm ($id, $org)" "Profile installs a root/trusted certificate (TLS interception possible)" ;; esac
    case "$pt" in *com.apple.proxy*|*com.apple.webcontent-filter*|*com.apple.vpn*|*com.apple.dnsSettings*) finding Medium Profiles "$nm ($id, $org)" "Profile configures proxy / content filter / VPN / DNS" ;; esac
    finding Low Profiles "$nm ($id, $org)" "Configuration profile installed (verify it is from your MDM)"
  done
  ds_init ManagedPreferences Path Modified_UTC
  local f
  for f in /Library/Managed\ Preferences/*.plist /Library/Managed\ Preferences/*/*.plist; do [ -f "$f" ] && ds_row ManagedPreferences "$f" "$(file_mtime_utc "$f")"; done
  return 0
}

# ----- modules/Quarantine.sh -----
# Quarantine - LaunchServices QuarantineEventsV2 (download history incl. non-browser agents) per user
# shellcheck shell=bash
collect_Quarantine() {
  ds_init Events User Timestamp_UTC AgentName AgentBundleID DataURL OriginURL SenderName SenderAddress TypeNumber EventID
  if [ -z "$SQLITE" ]; then perm_err sqlite3 "sqlite3 not found"; return 0; fi
  local u home db c
  list_user_homes > "$STATE/tmp/homes.txt"
  while IFS="	" read -r u home; do
    db="$home/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2"
    [ -f "$db" ] || continue; can_read "$db" "$db ($u)" || continue
    c=$(copy_db "$db" "$STATE/tmp/q/$u") || continue
    sq_ds Events "$c" "SELECT datetime(LSQuarantineTimeStamp + 978307200, 'unixepoch'), LSQuarantineAgentName, LSQuarantineAgentBundleIdentifier, LSQuarantineDataURLString, LSQuarantineOriginURLString, LSQuarantineSenderName, LSQuarantineSenderAddress, LSQuarantineTypeNumber, LSQuarantineEventIdentifier FROM LSQuarantineEvent ORDER BY LSQuarantineTimeStamp DESC LIMIT $HIST_CAP" "$u"
    rm -rf "$STATE/tmp/q/$u"
  done < "$STATE/tmp/homes.txt"
  tl_from_ds Events 2 Quarantine "Downloaded (quarantine event)" "5+3" "=QuarantineEventsV2"
  awk "$AWK_CSV"'NR > 1 { parsecsv($0, f); print f[1] "\t" f[2] "\t" f[3] "\t" f[5] }' "$(ds_file Events)" | while IFS="	" read -r u ts ag url; do
    case "$url" in
      http://[0-9]*.[0-9]*.[0-9]*.[0-9]*/*|https://[0-9]*.[0-9]*.[0-9]*.[0-9]*/*|http://[0-9]*.[0-9]*.[0-9]*.[0-9]*:*|https://[0-9]*.[0-9]*.[0-9]*.[0-9]*:*) finding Medium Quarantine "$u $ts UTC: $url ($ag)" "Download from a bare IP address" ;;
      *cdn.discordapp.com*|*pastebin.com*|*transfer.sh*|*ngrok*|*mega.nz*|*anonfiles*|*file.io*|*temp.sh*|*bashupload*|*trycloudflare.com*) finding Medium Quarantine "$u $ts UTC: $url ($ag)" "Download from a file-sharing / tunnelling service often abused for payload delivery" ;;
    esac
  done
  return 0
}

# ----- modules/RecentFiles.sh -----
# RecentFiles - Downloads (with WhereFroms/quarantine), Trash, staging dirs (/tmp, /Users/Shared, /var/tmp),
# shared file lists (sfl2/sfl3, raw copy), Finder Go-To history, KnowledgeC app usage, Spotlight recently used files
# shellcheck shell=bash
collect_RecentFiles() {
  local u home f st days cut
  [ "$QUICK" = 1 ] && days=7 || days="$BROWSER_DAYS"
  list_user_homes > "$STATE/tmp/homes.txt"
  ds_init Downloads User Path SizeBytes Modified_UTC Created_UTC Quarantine WhereFroms
  ds_init Trash User Path SizeBytes Modified_UTC
  ds_init SharedFileLists User File Modified_UTC SHA256
  ds_init FinderHistory User Key Value
  ds_init SpotlightRecentlyUsed User Path LastUsed_UTC
  while IFS="	" read -r u home; do
    if [ "$HAS_FDA" = 1 ] && [ -d "$home/Downloads" ] && can_read "$home/Downloads" "$home/Downloads ($u)"; then
      ls -t "$home/Downloads" 2>/dev/null | head -500 | while IFS= read -r f; do
        f="$home/Downloads/$f"; st=$(file_stat "$f")
        local wf=""; have mdls && wf=$(mdls -raw -name kMDItemWhereFroms "$f" 2>/dev/null | tr -d '\n' | sed -e 's/^(//' -e 's/)$//' -e 's/  */ /g'); case "$wf" in *null*) wf="" ;; esac
        ds_row Downloads "$u" "$f" "$(echo "$st" | cut -d'|' -f4)" "$(epoch_to_utc "${st%%|*}")" "$(file_birth_utc "$f")" "$(xattr -p com.apple.quarantine "$f" 2>/dev/null)" "$wf"
      done
    elif [ "$HAS_FDA" != 1 ]; then perm_err "$home/Downloads" "skipped: TCC-protected folder (would prompt) - grant Full Disk Access"; fi
    if [ -d "$home/.Trash" ] && ls "$home/.Trash" >/dev/null 2>&1; then
      for f in "$home"/.Trash/* "$home"/.Trash/.[!.]*; do [ -e "$f" ] || continue; st=$(file_stat "$f"); ds_row Trash "$u" "$f" "$(echo "$st" | cut -d'|' -f4)" "$(epoch_to_utc "${st%%|*}")"; done
    elif [ -d "$home/.Trash" ]; then perm_err "$home/.Trash" "not readable (Full Disk Access required)"; fi
    local sfl="$home/Library/Application Support/com.apple.sharedfilelist"
    if [ -d "$sfl" ] && can_read "$sfl" "$sfl ($u)"; then
      find "$sfl" -type f \( -name '*.sfl*' -o -name '*.btm' \) 2>/dev/null | while IFS= read -r f; do
        ds_row SharedFileLists "$u" "$f" "$(file_mtime_utc "$f")" "$(sha256_file "$f")"
        mkdir -p "$CASE/raw/RecentFiles/sharedfilelist/$u"; cp -p "$f" "$CASE/raw/RecentFiles/sharedfilelist/$u/" 2>/dev/null
      done
    fi
    local fp="$home/Library/Preferences/com.apple.finder.plist" k v
    if [ -f "$fp" ]; then for k in GoToField GoToFieldHistory RecentMoveAndCopyDestinations FXConnectToLastURL; do
      v=$(plist_json "$fp" "$k"); [ -n "$v" ] && ds_row FinderHistory "$u" "$k" "$v"; done; fi
    if [ "$QUICK" != 1 ] && [ "$HAS_FDA" = 1 ] && have mdfind; then
      with_timeout 120 mdfind -onlyin "$home" "kMDItemLastUsedDate >= \$time.today(-$days)" 2>/dev/null | head -1000 | while IFS= read -r f; do
        ds_row SpotlightRecentlyUsed "$u" "$f" "$(mdls -raw -name kMDItemLastUsedDate "$f" 2>/dev/null | cut -c1-19 | sed 's/(null)//')"
      done
    fi
  done < "$STATE/tmp/homes.txt"
  tl_from_ds Downloads 4 RecentFiles "Download file modified" "2+7" "=Downloads"
  tl_from_ds SpotlightRecentlyUsed 3 RecentFiles "File last used (Spotlight)" 2 "=kMDItemLastUsedDate"

  ds_init StagingDirs Path SizeBytes Modified_UTC Owner Executable FileType
  local d
  for d in /tmp/ /private/var/tmp/ /Users/Shared/ /private/var/root/.Trash/; do
    [ -d "$d" ] || continue
    find "$d" -xdev -maxdepth 3 -type f -mtime "-$days" 2>/dev/null | grep -v "^$CASE" | head -1000 | while IFS= read -r f; do
      st=$(file_stat "$f"); local ex=no ft=""
      [ -x "$f" ] && ex=yes
      if [ "$ex" = yes ] || case "$f" in *.sh|*.py|*.command|*.scpt|*.dylib|*.pkg|*.dmg|*.app/*) true ;; *) false ;; esac; then ft=$(file -b "$f" 2>/dev/null | cut -c1-80); fi
      ds_row StagingDirs "$f" "$(echo "$st" | cut -d'|' -f4)" "$(epoch_to_utc "${st%%|*}")" "$(echo "$st" | cut -d'|' -f3)" "$ex" "$ft"
      case "$ft" in *Mach-O*|*script*|*executable*) finding Medium RecentFiles "$f ($ft)" "Executable/script in a temporary or shared folder modified in the last $days days" ;; esac
    done
  done
  tl_from_ds StagingDirs 3 RecentFiles "File modified (staging dir)" "1+6" "=find"

  ds_init KnowledgeC Database Start_UTC End_UTC Stream Value
  if [ -n "$SQLITE" ]; then
    cut=$(( $(epoch_now) - days * 86400 - 978307200 ))
    local q="SELECT datetime(ZSTARTDATE+978307200,'unixepoch'), datetime(ZENDDATE+978307200,'unixepoch'), ZSTREAMNAME, ZVALUESTRING FROM ZOBJECT WHERE ZSTREAMNAME IN ('/app/usage','/app/inFocus','/app/webUsage','/display/isBacklit','/device/isLocked','/app/activity') AND ZSTARTDATE > $cut ORDER BY ZSTARTDATE DESC LIMIT $HIST_CAP" db c
    db=/private/var/db/CoreDuet/Knowledge/knowledgeC.db
    if [ -f "$db" ] && can_read "$db" "$db (KnowledgeC - root + Full Disk Access)"; then
      c=$(copy_db "$db" "$STATE/tmp/kc/system") && sq_ds KnowledgeC "$c" "$q" "$db"
    fi
    while IFS="	" read -r u home; do
      db="$home/Library/Application Support/Knowledge/knowledgeC.db"
      [ -f "$db" ] || continue; can_read "$db" "$db ($u)" || continue
      c=$(copy_db "$db" "$STATE/tmp/kc/$u") && sq_ds KnowledgeC "$c" "$q" "$db"
    done < "$STATE/tmp/homes.txt"
    rm -rf "$STATE/tmp/kc"
    tl_from_ds KnowledgeC 2 KnowledgeC "#4" 5 1
  fi
  return 0
}

# ----- modules/Sharing.sh -----
# Sharing - file shares and remote services (SSH, Screen Sharing, ARD, Remote Apple Events, SMB/AFP, Internet Sharing, AirPlay receiver)
# shellcheck shell=bash
collect_Sharing() {
  ds_init Services Service Label LoadedOrListening Detail
  local ll; ll=$(launchctl list 2>/dev/null)
  capture launchctl_print_disabled 30 launchctl print-disabled system
  local net; net=$(netstat -an 2>/dev/null | grep LISTEN)
  _svc() { # name label port
    local name="$1" label="$2" port="$3" on=no det=""
    printf '%s\n' "$ll" | grep -q "[[:space:]]$label\$" && { on=yes; det="launchd job loaded"; }
    if [ -n "$port" ] && printf '%s\n' "$net" | grep -Eq "[.:]${port}[[:space:]]"; then on=yes; det="$det; listening on $port"; fi
    grep -q "\"$label\" => disabled\|\"$label\" => true" "$(raw_path launchctl_print_disabled)" 2>/dev/null && det="$det; disabled override"
    ds_row Services "$name" "$label" "$on" "$det"
    echo "$on"
  }
  local ssh scr ard rae smb afp
  ssh=$(_svc "Remote Login (SSH)" com.openssh.sshd 22)
  scr=$(_svc "Screen Sharing (VNC)" com.apple.screensharing 5900)
  ard=$(_svc "Remote Management (ARD)" com.apple.RemoteDesktop.agent 3283)
  rae=$(_svc "Remote Apple Events" com.apple.AEServer 3031)
  smb=$(_svc "File Sharing (SMB)" com.apple.smbd 445)
  afp=$(_svc "File Sharing (AFP)" com.apple.AppleFileServer 548)
  _svc "Internet Sharing" com.apple.InternetSharing "" >/dev/null
  _svc "Printer Sharing (CUPS)" org.cups.cupsd 631 >/dev/null
  _svc "AirPlay Receiver" com.apple.AirPlayXPCHelper 7000 >/dev/null
  [ "$ssh" = yes ] && finding Medium Sharing "Remote Login (SSH) enabled" "SSH server is enabled - check authorized_keys and /var/log for logins"
  [ "$scr" = yes ] && finding Medium Sharing "Screen Sharing enabled" "VNC/Screen Sharing is enabled"
  [ "$ard" = yes ] && finding Medium Sharing "Remote Management (ARD) enabled" "Apple Remote Desktop agent is enabled"
  [ "$rae" = yes ] && finding Medium Sharing "Remote Apple Events enabled" "Remote Apple Events allow remote AppleScript execution"
  [ "$smb" = yes ] || [ "$afp" = yes ] && finding Low Sharing "File sharing enabled" "SMB/AFP file sharing is enabled"
  ds_init Shares Name Path Detail
  if have sharing; then
    capture sharing_list 30 sharing -l
    awk '/^name:/{ n = $0; sub(/^name:[ \t]*/, "", n) } /^path:/{ p = $0; sub(/^path:[ \t]*/, "", p); printf "\"%s\",\"%s\",\"\"\n", n, p }' "$(raw_path sharing_list)" >> "$(ds_file Shares)"
  fi
  capture ard_settings 15 defaults read /Library/Preferences/com.apple.RemoteManagement
  capture ssh_config 10 cat /etc/ssh/sshd_config
  [ -d /etc/ssh/sshd_config.d ] && capture sshd_config_d 10 sh -c 'cat /etc/ssh/sshd_config.d/*'
  grep -Eiq '^[[:space:]]*PermitRootLogin[[:space:]]+yes' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/* 2>/dev/null && finding Medium Sharing "sshd PermitRootLogin yes" "SSH allows direct root login"
  capture smb_shares 15 smbutil statshares -a
  capture mounts 15 mount
  return 0
}

# ----- modules/ShellHistory.sh -----
# ShellHistory - zsh/bash/sh/python/node/mysql/psql histories per user (incl. root); raw copies hashed
# shellcheck shell=bash
collect_ShellHistory() {
  ds_init Commands User File LineNo Timestamp_UTC Command
  ds_init Files User File SizeBytes Modified_UTC SHA256 Lines
  local u home f rel dest
  list_user_homes > "$STATE/tmp/homes.txt"
  grep -q "^root	" "$STATE/tmp/homes.txt" || { [ -d /var/root ] && printf 'root\t/var/root\n' >> "$STATE/tmp/homes.txt"; }
  while IFS="	" read -r u home; do
    for f in "$home"/.zsh_history "$home"/.bash_history "$home"/.sh_history "$home"/.python_history "$home"/.node_repl_history "$home"/.mysql_history "$home"/.psql_history "$home"/.zsh_sessions/*.history "$home"/.bash_sessions/*.history "$home"/.local/share/fish/fish_history; do
      [ -f "$f" ] || continue; can_read "$f" "$f ($u)" || continue
      rel="${f#"$home"/}"; dest="$CASE/shellhistory/$u/$(printf '%s' "$rel" | tr '/' '_')"
      mkdir -p "$CASE/shellhistory/$u"; cp -p "$f" "$dest" 2>/dev/null
      ds_row Files "$u" "$f" "$(file_stat "$f" | cut -d'|' -f4)" "$(file_mtime_utc "$f")" "$(sha256_file "$f")" "$(wc -l < "$f" | tr -d ' ')"
      LC_ALL=C tail -n "$HIST_CAP" "$f" | LC_ALL=C awk -v u="$u" -v fn="$f" "$AWK_TIME"'
        function q(s){ gsub(/[[:cntrl:]]/, " ", s); gsub(/"/, "\"\"", s); return "\"" s "\"" }
        { ts = ""; cmd = $0
          if (cmd ~ /^: [0-9]+:[0-9]+;/) { e = cmd; sub(/^: /, "", e); sub(/:.*/, "", e); ts = utc(e + 0); sub(/^: [0-9]+:[0-9]+;/, "", cmd) }
          else if (cmd ~ /^#[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]+$/) { pend = utc(substr(cmd, 2) + 0); next }
          else if (cmd ~ /^- cmd: /) { sub(/^- cmd: /, "", cmd) }
          else if (cmd ~ /^  when: [0-9]+$/) { next }
          if (ts == "" && pend != "") { ts = pend; pend = "" }
          if (cmd == "") next
          print q(u) "," q(fn) "," q(NR) "," q(ts) "," q(cmd) }' >> "$(ds_file Commands)"
    done
  done < "$STATE/tmp/homes.txt"
  tl_from_ds Commands 4 ShellHistory "Shell command" 5 2
  grep -Ei "$SUSP_CMD_RE" "$(ds_file Commands)" | head -200 | awk "$AWK_CSV"'{ parsecsv($0, f); print f[1] "\t" f[2] "\t" f[4] "\t" f[5] }' | while IFS="	" read -r u fn ts cmd; do
    case "$cmd" in *dump-keychain*|*"csrutil disable"*|*"spctl --master-disable"*|*"spctl --global-disable"*|*/dev/tcp/*|*"bash -i"*|*"nc -e"*|*"find-generic-password"*-w*) sev=High ;; *) sev=Medium ;; esac
    finding "$sev" ShellHistory "$u: $cmd${ts:+ ($ts UTC)}" "Suspicious command in shell history ($(basename "$fn"))"
  done
  return 0
}

# ----- modules/SystemInfo.sh -----
# SystemInfo - OS/hardware, boot/uptime, SIP, SSV, Gatekeeper, FileVault, Secure Boot, XProtect/MRT, update settings
# shellcheck shell=bash
collect_SystemInfo() {
  ds_init Info Item Value
  local v arch sip ssv gk fv sb xp xpr mrt bt
  arch=$(uname -m)
  ds_row Info ProductName "$(sw_vers -productName 2>/dev/null)"
  ds_row Info ProductVersion "$(sw_vers -productVersion 2>/dev/null)"
  ds_row Info BuildVersion "$(sw_vers -buildVersion 2>/dev/null)"
  ds_row Info Kernel "$(uname -a)"
  ds_row Info Architecture "$arch"
  ds_row Info Rosetta2 "$( [ -f /Library/Apple/usr/share/rosetta/rosetta ] && echo installed || echo no)"
  ds_row Info Model "$(sysctl -n hw.model 2>/dev/null)"
  ds_row Info CPU "$(sysctl -n machdep.cpu.brand_string 2>/dev/null)"
  ds_row Info MemoryBytes "$(sysctl -n hw.memsize 2>/dev/null)"
  ds_row Info SerialNumber "$(ioreg -rd1 -c IOPlatformExpertDevice 2>/dev/null | awk -F'"' '/IOPlatformSerialNumber/{print $4}')"
  ds_row Info HardwareUUID "$(ioreg -rd1 -c IOPlatformExpertDevice 2>/dev/null | awk -F'"' '/IOPlatformUUID/{print $4}')"
  ds_row Info ComputerName "$(scutil --get ComputerName 2>/dev/null)"
  ds_row Info LocalHostName "$(scutil --get LocalHostName 2>/dev/null)"
  ds_row Info HostName "$(hostname)"
  bt=$(sysctl -n kern.boottime 2>/dev/null | sed -n 's/.*sec = \([0-9]*\).*/\1/p'); bt=$(epoch_to_utc "$bt")
  ds_row Info BootTime_UTC "$bt"; tl_add "$bt" System "System boot" "kern.boottime" "sysctl"
  ds_row Info Uptime "$(uptime 2>/dev/null)"
  ds_row Info TimeZone "$(readlink /etc/localtime 2>/dev/null | sed 's#.*/zoneinfo/##')"
  ds_row Info CollectedAt_UTC "$(date -u '+%Y-%m-%d %H:%M:%S')"
  ds_row Info LocalUTCOffset "$LOCAL_OFF"
  if [ -e /var/db/.AppleSetupDone ]; then v=$(file_mtime_utc /var/db/.AppleSetupDone); ds_row Info SetupAssistantDone_UTC "$v"; tl_add "$v" System "Setup Assistant completed (OS install/first setup)" "/var/db/.AppleSetupDone" "mtime"; fi
  ds_row Info Firmware "$(system_profiler SPHardwareDataType 2>/dev/null | awk -F': ' '/System Firmware Version|Boot ROM Version/{print $2; exit}')"

  sip=$(csrutil status 2>&1 | head -5 | tr '\n' ' '); ds_row Info SIP "$sip"
  ssv=$(csrutil authenticated-root status 2>&1 | head -1); ds_row Info AuthenticatedRoot "$ssv"
  gk=$(spctl --status 2>&1 | head -1); ds_row Info Gatekeeper "$gk"
  fv=$(fdesetup status 2>&1 | head -2 | tr '\n' ' '); ds_row Info FileVault "$fv"
  if [ "$arch" = arm64 ]; then
    sb=$(with_timeout 20 bputil -d 2>&1 </dev/null | awk -F': ' '/Security Mode|Local Policy|Kext|Enabled/{printf "%s; ", $0}')
    [ -n "$sb" ] || sb="(bputil -d unavailable - check Startup Security Utility)"
  else
    sb=$(nvram 94b73556-2197-4702-82a8-3e1337dafbfb:AppleSecureBootPolicy 2>/dev/null | awk '{print $2}')
    case "$sb" in *%02*) sb="Full Security (T2)" ;; *%01*) sb="Medium Security (T2)" ;; *%00*) sb="No Security (T2)" ;; '') sb="n/a (no T2 chip or not readable)" ;; esac
  fi
  ds_row Info SecureBoot "$sb"
  local xpb=/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist
  xp=$(plist_raw "$xpb" CFBundleShortVersionString); ds_row Info XProtectVersion "${xp:-not found}"
  xpr=$(plist_raw /Library/Apple/System/Library/CoreServices/XProtect.app/Contents/Info.plist CFBundleShortVersionString); ds_row Info XProtectRemediatorVersion "${xpr:-not found}"
  mrt=$(plist_raw /Library/Apple/System/Library/CoreServices/MRT.app/Contents/Info.plist CFBundleShortVersionString); ds_row Info MRTVersion "${mrt:-not present (replaced by XProtect Remediator on macOS 13+)}"
  have xprotect && ds_row Info XProtectCLI "$(with_timeout 20 xprotect version 2>&1 | tr '\n' ' ')"
  [ -e "$xpb" ] && ds_row Info XProtectBundleModified_UTC "$(file_mtime_utc "$xpb")"
  local su=/Library/Preferences/com.apple.SoftwareUpdate.plist k
  for k in AutomaticCheckEnabled AutomaticDownload CriticalUpdateInstall ConfigDataInstall AutomaticallyInstallMacOSUpdates LastSuccessfulDate; do
    v=$(plist_raw "$su" "$k"); ds_row Info "SoftwareUpdate.$k" "$v"
  done
  capture system_profiler_hw_sw 120 system_profiler SPHardwareDataType SPSoftwareDataType
  capture csrutil 15 csrutil status
  capture softwareupdate_history 60 softwareupdate --history

  case "$sip" in *disabled*|*Custom\ Configuration*) finding High SystemInfo "SIP: $sip" "System Integrity Protection is disabled or customised" ;; esac
  case "$ssv" in *disabled*) finding High SystemInfo "Authenticated Root: $ssv" "Signed System Volume (authenticated root) disabled" ;; esac
  case "$gk" in *disabled*) finding High SystemInfo "Gatekeeper: $gk" "Gatekeeper assessments are disabled" ;; esac
  case "$fv" in *"FileVault is Off"*) finding Medium SystemInfo "FileVault: $fv" "FileVault disk encryption is off" ;; esac
  case "$sb" in *Reduced*|*Permissive*|*Medium\ Security*|*No\ Security*) finding Medium SystemInfo "Secure Boot: $sb" "Startup security is not Full Security" ;; esac
  [ "$(plist_raw "$su" CriticalUpdateInstall)" = false ] || [ "$(plist_raw "$su" CriticalUpdateInstall)" = 0 ] && finding Low SystemInfo "SoftwareUpdate CriticalUpdateInstall=false" "Automatic security responses / XProtect data updates disabled"
  [ "$IS_MAC" = 1 ] && [ -z "$xp" ] && finding Medium SystemInfo "XProtect" "XProtect bundle not found"
  return 0
}

# ----- modules/TCC.sh -----
# TCC - privacy permission grants (system + per-user TCC.db): Full Disk Access, Accessibility, Screen Recording, Input Monitoring...
# shellcheck shell=bash
_tcc_db() { # scope dbpath
  local scope="$1" db="$2" c n0 n1
  [ -f "$db" ] || return 0
  can_read "$db" "$db (TCC - needs Full Disk Access)" || return 0
  c=$(copy_db "$db" "$STATE/tmp/tcc/$scope") || return 0
  n0=$(wc -l < "$(ds_file Grants)")
  sq_ds Grants "$c" "SELECT service, client, client_type, CASE auth_value WHEN 0 THEN 'denied' WHEN 2 THEN 'allowed' WHEN 3 THEN 'limited' ELSE auth_value END, auth_reason, datetime(last_modified,'unixepoch'), indirect_object_identifier FROM access ORDER BY last_modified DESC" "$scope" "$db"
  n1=$(wc -l < "$(ds_file Grants)")
  if [ "$n0" = "$n1" ]; then
    sq_ds Grants "$c" "SELECT service, client, client_type, CASE allowed WHEN 1 THEN 'allowed' ELSE 'denied' END, prompt_count, datetime(last_modified,'unixepoch'), '' FROM access" "$scope" "$db"
  fi
  rm -rf "$STATE/tmp/tcc/$scope"
}
collect_TCC() {
  ds_init Grants Scope Database Service Client ClientType Auth AuthReason LastModified_UTC IndirectObject
  if [ -z "$SQLITE" ]; then perm_err sqlite3 "sqlite3 not found"; return 0; fi
  _tcc_db System "/Library/Application Support/com.apple.TCC/TCC.db"
  local u home
  list_user_homes | while IFS="	" read -r u home; do _tcc_db "User:$u" "$home/Library/Application Support/com.apple.TCC/TCC.db"; done
  [ "$HAS_FDA" = 1 ] || echo "Full Disk Access missing - TCC databases not readable" > "$STATE/tmp/TCC.note"
  tl_from_ds Grants 8 TCC "#6" "3+4" 2
  awk "$AWK_CSV"'NR > 1 { parsecsv($0, f); if (f[6] == "allowed") print f[1] "\t" f[3] "\t" f[4] "\t" f[8] }' "$(ds_file Grants)" | while IFS="	" read -r sc sv cl lm; do
    case "$sv" in kTCCServiceSystemPolicyAllFiles|kTCCServiceAccessibility|kTCCServiceScreenCapture|kTCCServiceListenEvent|kTCCServicePostEvent|kTCCServiceSystemPolicySysAdminFiles|kTCCServiceEndpointSecurityClient|kTCCServiceDeveloperTool)
      case "$cl" in com.apple.*|/System/*|/usr/libexec/*|/usr/sbin/*) ;;
        /*) if is_suspicious_path "$cl"; then finding High TCC "$sv -> $cl ($sc)" "Sensitive privacy permission granted to a binary in a temporary/shared/hidden location"
            else finding Medium TCC "$sv -> $cl ($sc, $lm UTC)" "Sensitive privacy permission granted to a non-bundled binary path"; fi ;;
        *) finding Low TCC "$sv -> $cl ($sc, $lm UTC)" "Sensitive privacy permission granted to a third-party app (verify)" ;;
      esac ;;
    esac
  done
  return 0
}

# ----- modules/UnifiedLogs.sh -----
# UnifiedLogs - targeted `log show` queries (auth, sudo, ssh, Gatekeeper, XProtect, TCC, BTM, USB, remote access,
# installs, osascript, MDM) for the last N days + copies of classic text logs
# shellcheck shell=bash
UL_QUERIES='sudo|process == "sudo"
ssh|process == "sshd"
auth_login|(process == "loginwindow" OR process == "authorizationhost" OR process == "opendirectoryd") AND (eventMessage CONTAINS[c] "authenticat" OR eventMessage CONTAINS[c] "logged in" OR eventMessage CONTAINS[c] "login failed")
gatekeeper|process == "syspolicyd" AND (eventMessage CONTAINS[c] "notariz" OR eventMessage CONTAINS[c] "GK scan" OR eventMessage CONTAINS[c] "blocked" OR eventMessage CONTAINS[c] "prompt shown" OR eventMessage CONTAINS[c] "malware")
xprotect|subsystem BEGINSWITH "com.apple.XProtect" OR process BEGINSWITH "XProtect" OR (process == "syspolicyd" AND eventMessage CONTAINS[c] "xprotect")
tcc|subsystem == "com.apple.TCC" AND eventMessage BEGINSWITH "AUTHREQ_RESULT"
btm|subsystem == "com.apple.backgroundtaskmanagement" AND (eventMessage CONTAINS[c] "register" OR eventMessage CONTAINS[c] "new item" OR eventMessage CONTAINS[c] "added")
usb|process == "kernel" AND (eventMessage CONTAINS "USBMSC" OR eventMessage CONTAINS[c] "USB device")
mounts|process == "diskarbitrationd" AND eventMessage CONTAINS[c] "mounted"
remote_access|process == "screensharingd" OR process == "ARDAgent" OR process == "sshd-session"
installs|(process == "installd" OR process == "system_installd" OR process == "softwareupdated" OR process == "installer") AND eventMessage CONTAINS[c] "install"
osascript|process == "osascript"
mdm_profiles|process == "mdmclient" AND (eventMessage CONTAINS[c] "install" OR eventMessage CONTAINS[c] "profile")'

collect_UnifiedLogs() {
  ds_init Events Query Timestamp_UTC Process PID Message
  local name pred out to n
  [ "$QUICK" = 1 ] && to=120 || to=300
  if ! have log || [ "$IS_MAC" != 1 ]; then perm_err "log show" "not available (not macOS)"; fi
  printf '%s\n' "$UL_QUERIES" > "$STATE/tmp/ulq.txt"
  while IFS='|' read -r name pred; do
    [ -n "$name" ] || continue
    have log && [ "$IS_MAC" = 1 ] || break
    out="$CASE/raw/UnifiedLogs/$name.txt"; mkdir -p "$CASE/raw/UnifiedLogs"
    with_timeout "$to" log show --style syslog --last "${LOG_DAYS}d" --predicate "$pred" 2>"$STATE/tmp/ul.err" | tail -n "$LOG_CAP" > "$out"
    [ -s "$STATE/tmp/ul.err" ] && is_perm_msg "$(cat "$STATE/tmp/ul.err")" && perm_err "log show ($name)" "$(head -c 200 "$STATE/tmp/ul.err")"
    awk -v q="$name" "$AWK_TIME"'
      function c(s){ gsub(/[[:cntrl:]]/, " ", s); gsub(/"/, "\"\"", s); return "\"" s "\"" }
      $1 ~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]$/ && NF >= 4 {
        t = $2; off = substr(t, length(t) - 4); ts = loc2utc($1 " " substr(t, 1, 8), off)
        p = $4; pid = p; sub(/\[.*/, "", p); sub(/^[^[]*\[/, "", pid); sub(/\].*/, "", pid)
        m = $0; sub(/^[^ ]+ +[^ ]+ +[^ ]+ +[^ ]+ */, "", m); if (length(m) > 1000) m = substr(m, 1, 1000)
        print c(q) "," c(ts) "," c(p) "," c(pid) "," c(m) }' "$out" >> "$(ds_file Events)"
  done < "$STATE/tmp/ulq.txt"
  tl_from_ds Events 2 UnifiedLog "#1" "3+5" "=log show"
  local f; f=$(ds_file Events)
  n=$(grep -c '^"sudo",.*incorrect password' "$f"); [ "$n" -gt 0 ] && finding Low UnifiedLogs "sudo: $n incorrect password event(s)" "Failed sudo attempts in the last $LOG_DAYS day(s)"
  n=$(grep -Ec '^"ssh",.*(Failed password|Invalid user|authentication failure)' "$f"); [ "$n" -gt 10 ] && finding Medium UnifiedLogs "sshd: $n failed authentication event(s)" "Possible SSH brute force"
  n=$(grep -Ec '^"ssh",.*Accepted (password|publickey)' "$f"); [ "$n" -gt 0 ] && finding Medium UnifiedLogs "sshd: $n accepted login(s)" "Successful SSH logins in the last $LOG_DAYS day(s) - verify source IPs"
  grep -Ei '^"xprotect",.*(remediat|detected|malware|found)' "$f" | head -20 | while IFS= read -r l; do finding High UnifiedLogs "$(printf '%s' "$l" | cut -c1-300)" "XProtect / XProtect Remediator detection or remediation"; done
  grep -Ei '^"gatekeeper",.*(malware|blocked)' "$f" | head -20 | while IFS= read -r l; do finding Medium UnifiedLogs "$(printf '%s' "$l" | cut -c1-300)" "Gatekeeper blocked or flagged an item"; done
  grep -E '^"remote_access",' "$f" | head -5 | while IFS= read -r l; do finding Medium UnifiedLogs "$(printf '%s' "$l" | cut -c1-300)" "Screen Sharing / ARD / SSH session activity"; done
  # classic text logs (tails) and audit trail listing
  local lf
  for lf in /var/log/system.log /var/log/install.log /var/log/wifi.log /var/log/fsck_apfs.log /var/log/jamf.log /Library/Logs/DiagnosticReports; do
    [ -e "$lf" ] || continue
    if [ -d "$lf" ]; then capture "list_$(basename "$lf")" 30 ls -la "$lf"
    else can_read "$lf" && tail -n 5000 "$lf" > "$CASE/raw/UnifiedLogs/tail_$(basename "$lf").txt" 2>/dev/null; fi
  done
  [ -d /var/audit ] && capture audit_trail_listing 15 ls -la /var/audit
  return 0
}

# ----- modules/Users.sh -----
# Users - local accounts, admins, groups, sessions/login history, auto-login, sudoers, SSH keys
# shellcheck shell=bash
collect_Users() {
  ds_init Accounts User UID RealName Home Shell Hidden Admin SecureToken Created_UTC PasswordLastSet_UTC FailedLogins LastFailedLogin_UTC
  local u id rn home sh hid adm tok apd cr pls fl lfl now
  now=$(epoch_now)
  if have dscl; then
    dscl . -list /Users UniqueID 2>/dev/null > "$STATE/tmp/users.txt"
    while read -r u id; do
      rn=$(dscl . -read "/Users/$u" RealName 2>/dev/null | sed -n '2p;s/^RealName: //p' | head -1 | sed 's/^ *//')
      home=$(dscl . -read "/Users/$u" NFSHomeDirectory 2>/dev/null | sed -n 's/^NFSHomeDirectory: //p')
      sh=$(dscl . -read "/Users/$u" UserShell 2>/dev/null | sed -n 's/^UserShell: //p')
      hid=$(dscl . -read "/Users/$u" IsHidden 2>/dev/null | sed -n 's/^IsHidden: //p')
      adm=no; dsmemberutil checkmembership -U "$u" -G admin 2>/dev/null | grep -q "is a member" && adm=yes
      tok=""; cr=""; pls=""; fl=""; lfl=""
      if [ "$id" -ge 500 ] 2>/dev/null || [ "$id" = 0 ]; then
        tok=$(sysadminctl -secureTokenStatus "$u" 2>&1 | grep -o 'ENABLED\|DISABLED' | head -1)
        apd=$(dscl . -read "/Users/$u" accountPolicyData 2>/dev/null)
        cr=$(printf '%s\n' "$apd" | awk '/<key>creationTime<\/key>/{getline; gsub(/<[^>]*>|[ \t]/,""); print; exit}')
        pls=$(printf '%s\n' "$apd" | awk '/<key>passwordLastSetTime<\/key>/{getline; gsub(/<[^>]*>|[ \t]/,""); print; exit}')
        fl=$(printf '%s\n' "$apd" | awk '/<key>failedLoginCount<\/key>/{getline; gsub(/<[^>]*>|[ \t]/,""); print; exit}')
        lfl=$(printf '%s\n' "$apd" | awk '/<key>failedLoginTimestamp<\/key>/{getline; gsub(/<[^>]*>|[ \t]/,""); print; exit}')
        cr=$(epoch_to_utc "$cr"); pls=$(epoch_to_utc "$pls"); lfl=$(epoch_to_utc "$lfl")
      fi
      ds_row Accounts "$u" "$id" "$rn" "$home" "$sh" "$hid" "$adm" "$tok" "$cr" "$pls" "$fl" "$lfl"
      tl_add "$cr" Users "Account created" "$u (uid $id)" "dscl accountPolicyData"
      tl_add "$lfl" Users "Last failed login" "$u ($fl failed)" "dscl accountPolicyData"
      if [ "$id" = 0 ] && [ "$u" != root ]; then finding High Users "$u (uid 0)" "Non-root account with UID 0"; fi
      if [ "$id" -ge 500 ] 2>/dev/null; then
        [ "$hid" = 1 ] || [ "$hid" = yes ] && finding Medium Users "$u (uid $id)" "Hidden user account (IsHidden=1) with a regular UID"
        [ "$adm" = yes ] && finding Low Users "$u" "Local administrator account (verify it is expected)"
        case "$home" in /var/*|/private/*|/tmp/*|/Users/Shared*) finding Medium Users "$u home=$home" "Regular user with an unusual home directory" ;; esac
      fi
      if [ -n "$cr" ]; then local ce; ce=$(date -j -u -f '%Y-%m-%d %H:%M:%S' "$cr" +%s 2>/dev/null || date -u -d "$cr" +%s 2>/dev/null)
        [ -n "$ce" ] && [ $((now - ce)) -lt 2592000 ] && finding Medium Users "$u created $cr UTC" "Account created in the last 30 days"; fi
    done < "$STATE/tmp/users.txt"
  else
    awk -F: '{ printf "\"%s\",\"%s\",\"%s\",\"%s\",\"%s\",\"\",\"\",\"\",\"\",\"\",\"\",\"\"\n", $1, $3, $5, $6, $7 }' /etc/passwd >> "$(ds_file Accounts)"
  fi

  ds_init GroupMembers Group GID Members
  if have dscl; then
    dscl . -list /Groups PrimaryGroupID 2>/dev/null | while read -r g gid; do
      m=$(dscl . -read "/Groups/$g" GroupMembership 2>/dev/null | sed -n 's/^GroupMembership: //p')
      [ -n "$m" ] && ds_row GroupMembers "$g" "$gid" "$m"
    done
  fi
  local am; am=$(dscl . -read /Groups/admin GroupMembership 2>/dev/null | sed -n 's/^GroupMembership: //p')
  for u in $am; do case "$u" in root) ;; *) id "$u" >/dev/null 2>&1 || finding Medium Users "admin group member '$u'" "admin group references an account that does not exist locally" ;; esac; done

  capture who 15 who -a
  capture last 30 last
  ds_init LoginHistory User TTY Host LoginTime LogoutOrDuration
  last 2>/dev/null | awk '
    function q(s){ gsub(/"/,"\"\"",s); return "\"" s "\"" }
    NF >= 7 && $1 != "wtmp" && $1 != "" {
      u = $1; t = $2
      if ($3 ~ /^(Mon|Tue|Wed|Thu|Fri|Sat|Sun)$/) { h = ""; i = 3 } else { h = $3; i = 4 }
      lt = $i " " $(i+1) " " $(i+2) " " $(i+3); rest = ""
      for (k = i + 4; k <= NF; k++) rest = rest (rest == "" ? "" : " ") $k; sub(/^- /, "", rest)
      print q(u) "," q(t) "," q(h) "," q(lt) "," q(rest) }' | head -500 >> "$(ds_file LoginHistory)"

  ds_init LoginWindow Setting Value
  local lw=/Library/Preferences/com.apple.loginwindow.plist k v
  for k in autoLoginUser GuestEnabled lastUserName LoginwindowText SHOWFULLNAME DisableFDEAutoLogin LoginHook LogoutHook; do
    v=$(plist_raw "$lw" "$k"); [ -n "$v" ] && ds_row LoginWindow "$k" "$v"
  done
  [ -n "$(plist_raw "$lw" autoLoginUser)" ] && finding Medium Users "autoLoginUser=$(plist_raw "$lw" autoLoginUser)" "Automatic login is enabled"
  [ -e /etc/kcpassword ] && finding Medium Users "/etc/kcpassword" "Auto-login password file present (reversibly obfuscated password)"
  [ "$(plist_raw "$lw" GuestEnabled)" = true ] || [ "$(plist_raw "$lw" GuestEnabled)" = 1 ] && finding Low Users "Guest account" "Guest login is enabled"

  ds_init Sudoers File Line
  local f
  for f in /etc/sudoers /etc/sudoers.d/* /private/etc/sudoers.d/*; do
    [ -f "$f" ] || continue
    can_read "$f" || continue
    grep -v '^[[:space:]]*#' "$f" | grep -v '^[[:space:]]*$' | while IFS= read -r l; do
      ds_row Sudoers "$f" "$l"
      case "$l" in *NOPASSWD*) finding Medium Users "$f: $l" "sudo rule without password (NOPASSWD)" ;; esac
    done
    case "$f" in */sudoers.d/*) finding Low Users "$f" "Custom sudoers.d drop-in (mtime $(file_mtime_utc "$f") UTC)" ;; esac
  done

  ds_init SSHAuthorizedKeys User File KeyType Fingerprint Comment Modified_UTC
  list_user_homes | while IFS="	" read -r u home; do
    for f in "$home/.ssh/authorized_keys" "$home/.ssh/authorized_keys2"; do
      [ -f "$f" ] || continue; can_read "$f" || continue
      grep -v '^[[:space:]]*#' "$f" | grep -v '^[[:space:]]*$' | while IFS= read -r l; do
        local kt fp cm; kt=$(printf '%s' "$l" | grep -oE '(ssh|ecdsa|sk)-[A-Za-z0-9@.-]+' | head -1)
        fp=$(printf '%s\n' "$l" | ssh-keygen -lf - 2>/dev/null | awk '{print $2}')
        cm=$(printf '%s' "$l" | awk '{print $NF}')
        ds_row SSHAuthorizedKeys "$u" "$f" "$kt" "$fp" "$cm" "$(file_mtime_utc "$f")"
        [ "$u" = root ] && finding Medium Users "root authorized_keys: $cm" "SSH key grants direct root login"
      done
      finding Low Users "$f" "SSH authorized_keys present for $u (verify keys)"
    done
  done
}

# ===== end inlined =====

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
