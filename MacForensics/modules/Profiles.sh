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
