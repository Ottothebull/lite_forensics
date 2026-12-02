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
