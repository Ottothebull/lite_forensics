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
