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
