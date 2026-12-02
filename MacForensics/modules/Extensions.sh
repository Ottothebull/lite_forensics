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
