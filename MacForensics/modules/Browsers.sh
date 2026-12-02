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
