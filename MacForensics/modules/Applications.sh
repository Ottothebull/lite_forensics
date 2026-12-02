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
