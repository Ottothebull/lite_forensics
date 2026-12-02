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
