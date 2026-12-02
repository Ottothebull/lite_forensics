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
