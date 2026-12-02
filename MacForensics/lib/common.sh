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
