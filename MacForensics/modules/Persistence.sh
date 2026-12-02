# Persistence - launchd agents/daemons (all scopes, Label/Program/schedule + code signature), cron, periodic, at,
# emond, login/logout hooks, Background Task Management (sfltool dumpbtm), StartupItems, shell init files,
# authorization plugins, folder actions, re-opened apps
# shellcheck shell=bash

_lp_args() { # JSON array text -> space-joined arguments (display only)
  printf '%s' "$1" | sed -e 's/^\["//' -e 's/"\]$//' -e 's/","/ /g' -e 's/\\"/"/g'
}
_lp_first() { printf '%s' "$1" | sed -e 's/^\["//' -e 's/",.*//' -e 's/"\]$//' -e 's/\\"/"/g'; }

_launch_item() { # scope user plistpath
  local scope="$1" user="$2" f="$3" label prog argsj args runl keep sint scal watch dis uname exe ex cs sig auth team st own mt h envj
  label=$(plist_raw "$f" Label); prog=$(plist_raw "$f" Program); argsj=$(plist_json "$f" ProgramArguments)
  args=$(_lp_args "$argsj")
  exe="$prog"; [ -n "$exe" ] || exe=$(_lp_first "$argsj")
  if [ "$scope" = System ]; then
    ds_row LaunchItems "$scope" "$user" "$f" "$label" "$prog" "$args" "" "" "" "" "" "" "" "$exe" "" "SSV" "" "" "" "" ""
    return
  fi
  runl=$(plist_raw "$f" RunAtLoad); keep=$(plist_json "$f" KeepAlive); sint=$(plist_raw "$f" StartInterval)
  scal=$(plist_json "$f" StartCalendarInterval); watch=$(plist_json "$f" WatchPaths); dis=$(plist_raw "$f" Disabled); uname=$(plist_raw "$f" UserName)
  envj=$(plist_json "$f" EnvironmentVariables)
  ex=no; [ -n "$exe" ] && [ -e "$exe" ] && ex=yes
  cs=$(codesign_info "$exe"); sig="${cs%%|*}"; cs="${cs#*|}"; auth="${cs%%|*}"; team="${cs#*|}"
  st=$(file_stat "$f"); own=$(echo "$st" | cut -d'|' -f3); mt=$(epoch_to_utc "${st%%|*}")
  [ "$QUICK" = 1 ] || h=$(sha256_file "$f")
  ds_row LaunchItems "$scope" "$user" "$f" "$label" "$prog" "$args" "$runl" "$keep" "$sint" "$scal" "$watch" "$dis" "$uname" "$exe" "$ex" "$sig" "$auth" "$team" "$own" "$mt" "$h"
  tl_add "$mt" Persistence "launchd plist modified" "$scope: $label -> $exe" "$f"
  local item="$f ($label)"
  if [ -n "$exe" ] && is_suspicious_path "$exe"; then finding High Persistence "$item -> $exe" "launchd job runs a program from a temporary, shared or hidden location"; fi
  if is_suspicious_cmd "$args"; then finding High Persistence "$item: $args" "launchd job command line looks like download-and-execute / encoded / reverse-shell"; fi
  case "$(basename "$exe" 2>/dev/null)" in sh|bash|zsh|osascript|python*|perl*|ruby|curl|nc|node)
    finding Medium Persistence "$item: $args" "launchd job launches a shell or scripting interpreter" ;; esac
  case "$envj" in *DYLD_INSERT_LIBRARIES*|*DYLD_LIBRARY_PATH*) finding High Persistence "$item env=$envj" "launchd job injects dylibs via DYLD_* environment variables" ;; esac
  case "$sig" in
    missing) [ -n "$exe" ] && finding Medium Persistence "$item -> $exe" "launchd program does not exist (orphan or deleted payload)" ;;
    unsigned|invalid) finding Medium Persistence "$item -> $exe" "launchd program is $sig" ;;
    adhoc) finding Low Persistence "$item -> $exe" "launchd program is ad-hoc signed" ;;
  esac
  local base; base=$(basename "$f" .plist)
  [ -n "$label" ] && [ "$base" != "$label" ] && finding Low Persistence "$f (Label=$label)" "plist file name does not match its Label"
  if [ -n "${st%%|*}" ] && [ $(( $(epoch_now) - ${st%%|*} )) -lt 1209600 ] 2>/dev/null; then finding Low Persistence "$item" "launchd plist created/modified in the last 14 days ($mt UTC)"; fi
  case "$scope" in User*) case "$f" in */LaunchDaemons/*) finding Medium Persistence "$f" "LaunchDaemons folder inside a user home (non-standard)" ;; esac ;; esac
  [ "$own" != root ] && [ "$scope" = Library ] && finding Medium Persistence "$f owner=$own" "System-wide launchd plist not owned by root (writable by a user?)"
}

collect_Persistence() {
  ds_init LaunchItems Scope User Plist Label Program ProgramArguments RunAtLoad KeepAlive StartInterval StartCalendarInterval WatchPaths Disabled UserName Executable ExecExists Signing Authority TeamID PlistOwner PlistModified_UTC PlistSHA256
  local d f u home
  for d in /Library/LaunchAgents /Library/LaunchDaemons; do
    [ -d "$d" ] || continue; can_read "$d" || continue
    for f in "$d"/*.plist; do [ -f "$f" ] && _launch_item Library "" "$f"; done
  done
  list_user_homes > "$STATE/tmp/homes.txt"
  while IFS="	" read -r u home; do
    for d in "$home/Library/LaunchAgents" "$home/Library/LaunchDaemons"; do
      [ -d "$d" ] || continue; can_read "$d" "$d (user $u)" || continue
      for f in "$d"/*.plist; do [ -f "$f" ] && _launch_item "User" "$u" "$f"; done
    done
  done < "$STATE/tmp/homes.txt"
  for f in /Applications/*.app/Contents/Library/LaunchAgents/*.plist /Applications/*.app/Contents/Library/LaunchDaemons/*.plist; do
    [ -f "$f" ] && _launch_item AppBundle "" "$f"
  done
  for d in /System/Library/LaunchAgents /System/Library/LaunchDaemons /Library/Apple/System/Library/LaunchDaemons /Library/Apple/System/Library/LaunchAgents; do
    [ -d "$d" ] || continue
    for f in "$d"/*.plist; do [ -f "$f" ] && _launch_item System "" "$f"; done
  done
  capture launchctl_list_system 60 launchctl list
  capture launchctl_print_disabled_system 60 launchctl print-disabled system
  local cu cuid; cu=$(console_user); cuid=$(id -u "$cu" 2>/dev/null)
  if [ -n "$cuid" ] && [ "$cuid" != 0 ] && [ "$IS_MAC" = 1 ]; then
    capture "launchctl_list_gui_$cu" 60 launchctl asuser "$cuid" launchctl list
    capture "launchctl_print_disabled_gui_$cu" 60 launchctl print-disabled "gui/$cuid"
  fi

  # ---- cron / at / periodic
  ds_init Cron User Source Line
  local l
  for f in /usr/lib/cron/tabs/* /private/var/at/tabs/*; do
    [ -f "$f" ] || continue; can_read "$f" || continue
    grep -v '^[[:space:]]*#' "$f" | grep -v '^[[:space:]]*$' | while IFS= read -r l; do ds_row Cron "$(basename "$f")" "$f" "$l"
      finding Medium Persistence "crontab $(basename "$f"): $l" "User crontab entry"; is_suspicious_cmd "$l" && finding High Persistence "crontab $(basename "$f"): $l" "Suspicious cron command"; done
  done
  if [ -d /usr/lib/cron/tabs ] && ! ls /usr/lib/cron/tabs >/dev/null 2>&1; then perm_err /usr/lib/cron/tabs "not readable (needs root/FDA)"; fi
  if [ -f /etc/crontab ]; then grep -v '^[[:space:]]*#' /etc/crontab | grep -v '^[[:space:]]*$' | while IFS= read -r l; do ds_row Cron system /etc/crontab "$l"; finding Medium Persistence "/etc/crontab: $l" "System crontab entry (not used by default on macOS)"; done; fi
  ds_init AtJobs File Modified_UTC Command
  for f in /usr/lib/cron/jobs/* /private/var/at/jobs/*; do
    [ -f "$f" ] || continue; case "$(basename "$f")" in .lockfile|.SEQ) continue ;; esac
    ds_row AtJobs "$f" "$(file_mtime_utc "$f")" "$(tail -3 "$f" 2>/dev/null | tr '\n' ' ')"
    finding Medium Persistence "$f" "Pending at(1) job"
  done
  capture atq 10 atq
  ds_init Periodic Path Modified_UTC SHA256 Default
  local def=" daily/110.clean-tmps daily/130.clean-msgs daily/140.clean-rwho daily/199.rotate-fax daily/310.accounting daily/400.status-disks daily/420.status-network daily/430.status-rwho daily/999.local weekly/320.whatis weekly/999.local monthly/199.rotate-fax monthly/200.accounting monthly/999.local "
  for f in /etc/periodic/daily/* /etc/periodic/weekly/* /etc/periodic/monthly/* /usr/local/etc/periodic/*/* /etc/daily.local /etc/weekly.local /etc/monthly.local /etc/periodic.conf /etc/periodic.conf.local; do
    [ -f "$f" ] || continue
    local rel="${f#/etc/periodic/}" isdef=no
    case "$def" in *" $rel "*) isdef=yes ;; esac
    ds_row Periodic "$f" "$(file_mtime_utc "$f")" "$( [ "$QUICK" = 1 ] || sha256_file "$f")" "$isdef"
    [ $isdef = no ] && finding Medium Persistence "$f" "Non-default periodic script/config (runs as root daily/weekly/monthly)"
  done

  # ---- emond (removed in macOS 13 but check), hooks, StartupItems, legacy files
  ds_init OtherPersistence Type Path Detail Modified_UTC
  for f in /etc/emond.d/rules/* /private/var/db/emondClients/*; do
    [ -e "$f" ] || continue; ds_row OtherPersistence emond "$f" "" "$(file_mtime_utc "$f")"
    [ "$(basename "$f")" = SampleRules.plist ] || finding High Persistence "$f" "emond rule/client present (event monitor persistence)"
  done
  local lwp k v
  for lwp in /var/root/Library/Preferences/com.apple.loginwindow.plist /Library/Preferences/com.apple.loginwindow.plist; do
    [ -f "$lwp" ] || continue
    for k in LoginHook LogoutHook; do v=$(plist_raw "$lwp" "$k"); [ -n "$v" ] && { ds_row OtherPersistence "$k" "$lwp" "$v" "$(file_mtime_utc "$lwp")"; finding High Persistence "$k=$v ($lwp)" "Login/logout hook configured (deprecated mechanism, runs as root)"; }; done
  done
  while IFS="	" read -r u home; do
    lwp="$home/Library/Preferences/com.apple.loginwindow.plist"
    [ -f "$lwp" ] && for k in LoginHook LogoutHook; do v=$(plist_raw "$lwp" "$k"); [ -n "$v" ] && { ds_row OtherPersistence "$k" "$lwp" "$v" ""; finding High Persistence "$k=$v ($u)" "Login/logout hook configured"; }; done
    for f in "$home"/Library/Preferences/ByHost/com.apple.loginwindow.*.plist; do
      [ -f "$f" ] || continue; v=$(plist_json "$f" TALAppsToRelaunchAtLogin | grep -o '"BundleID":"[^"]*"' | cut -d'"' -f4 | tr '\n' ' ')
      [ -n "$v" ] && ds_row OtherPersistence ReopenAtLogin "$f" "$v" "$(file_mtime_utc "$f")"
    done
    for d in "$home/Library/Scripts/Folder Action Scripts" "$home/Library/Workflows/Applications/Folder Actions"; do
      [ -d "$d" ] || continue
      for f in "$d"/*; do [ -e "$f" ] || continue; ds_row OtherPersistence FolderAction "$f" "$u" "$(file_mtime_utc "$f")"; finding Medium Persistence "$f" "Folder Action script/workflow (runs when files land in a watched folder)"; done
    done
  done < "$STATE/tmp/homes.txt"
  for f in /Library/StartupItems/* /System/Library/StartupItems/*; do [ -e "$f" ] || continue; ds_row OtherPersistence StartupItem "$f" "" "$(file_mtime_utc "$f")"; finding Medium Persistence "$f" "Legacy StartupItem present"; done
  for f in /etc/rc.common /etc/rc.local /etc/launchd.conf /private/etc/launchd.conf /etc/rc.shutdown.local; do
    [ -f "$f" ] || continue; ds_row OtherPersistence LegacyRC "$f" "$(head -c 300 "$f" | tr '\n' ' ')" "$(file_mtime_utc "$f")"
    case "$f" in *launchd.conf|*rc.local|*rc.shutdown.local) finding High Persistence "$f" "Legacy startup file present (not used by modern macOS; possible persistence attempt)" ;; esac
  done

  # ---- Background Task Management (macOS 13+): login items, SMAppService, legacy agents/daemons with developer info
  ds_init BackgroundItems UID Name Type Disposition Developer TeamID Identifier URL ExecutablePath ParentIdentifier
  if have sfltool; then
    if [ "$IS_ROOT" = 1 ]; then
      capture sfltool_dumpbtm 120 sfltool dumpbtm
      awk '
        function q(s){ gsub(/"/,"\"\"",s); return "\"" s "\"" }
        function out(){ if (have) print q(uid) "," q(V["Name"]) "," q(V["Type"]) "," q(V["Disposition"]) "," q(V["Developer Name"]) "," q(V["Team Identifier"]) "," q(V["Identifier"]) "," q(V["URL"]) "," q(V["Executable Path"]) "," q(V["Parent Identifier"]); have = 0; delete V }
        /Records for UID/ { out(); uid = $0; sub(/.*Records for UID /, "", uid); sub(/ .*/, "", uid); next }
        /^[ \t]*#[0-9]+:/ { out(); have = 1; next }
        have && /:/ { k = $0; sub(/^[ \t]+/, "", k); v = k; sub(/:.*/, "", k); sub(/^[^:]*: ?/, "", v); if (!(k in V)) V[k] = v }
        END { out() }' "$(raw_path sfltool_dumpbtm)" >> "$(ds_file BackgroundItems)"
      awk "$AWK_CSV"'NR > 1 { parsecsv($0, f); print f[2] "\t" f[3] "\t" f[4] "\t" f[6] "\t" f[9] }' "$(ds_file BackgroundItems)" | while IFS="	" read -r n ty di tm ep; do
        case "$di" in *enabled*) ;; *) continue ;; esac
        [ -n "$ep" ] && is_suspicious_path "$ep" && finding High Persistence "BTM: $n -> $ep" "Enabled background item runs from a temporary/shared/hidden location"
        if [ -z "$tm" ] || [ "$tm" = "(null)" ]; then case "$ep" in /System/*|/usr/*|"") ;; *) finding Medium Persistence "BTM: $n ($ty) -> $ep" "Enabled background item without a developer Team ID" ;; esac; fi
      done
      for f in /private/var/db/com.apple.backgroundtaskmanagement/BackgroundItems-v*.btm; do [ -f "$f" ] || continue
        mkdir -p "$CASE/raw/Persistence/btm"; cp -p "$f" "$CASE/raw/Persistence/btm/" 2>/dev/null || perm_err "$f" "copy failed"; done
    else perm_err "sfltool dumpbtm" "requires root (sudo)"; fi
  fi

  # ---- shell init files
  ds_init ShellInitFiles User Path Modified_UTC SHA256 SuspiciousLines
  _shinit() { local u="$1" f="$2" s
    [ -f "$f" ] || return 0; can_read "$f" || return 0
    s=$(grep -Ei "$SUSP_CMD_RE|DYLD_INSERT_LIBRARIES|alias (sudo|ssh|ls)=" "$f" 2>/dev/null | head -5 | tr '\n' ' ')
    ds_row ShellInitFiles "$u" "$f" "$(file_mtime_utc "$f")" "$( [ "$QUICK" = 1 ] || sha256_file "$f")" "$s"
    [ -n "$s" ] && finding Medium Persistence "$f: $s" "Suspicious command in shell startup file (runs at every shell launch)"
    return 0; }
  for f in /etc/zshrc /etc/zprofile /etc/zshenv /etc/zlogin /etc/profile /etc/bashrc; do _shinit system "$f"; done
  while IFS="	" read -r u home; do
    for f in .zshrc .zprofile .zshenv .zlogin .zlogout .bash_profile .bashrc .profile .bash_login .config/fish/config.fish; do _shinit "$u" "$home/$f"; done
  done < "$STATE/tmp/homes.txt"

  # ---- authorization plugins
  ds_init AuthPlugins Path Signing Authority TeamID Modified_UTC
  for f in /Library/Security/SecurityAgentPlugins/*; do
    [ -e "$f" ] || continue; local cs; cs=$(codesign_info "$f")
    ds_row AuthPlugins "$f" "${cs%%|*}" "$(echo "$cs" | cut -d'|' -f2)" "$(echo "$cs" | cut -d'|' -f3)" "$(file_mtime_utc "$f")"
    finding Medium Persistence "$f ($(echo "$cs" | cut -d'|' -f2))" "Third-party authorization (SecurityAgent) plugin - runs in the login process"
  done
  if have security; then
    capture authorizationdb_login_console 30 security authorizationdb read system.login.console
    ds_init AuthMechanisms Mechanism ThirdParty
    grep '<string>' "$(raw_path authorizationdb_login_console)" 2>/dev/null | sed 's/.*<string>\(.*\)<\/string>.*/\1/' | grep ':' | while IFS= read -r l; do
      local pl="${l%%:*}" tp=no
      [ -e "/Library/Security/SecurityAgentPlugins/$pl.bundle" ] && tp=yes
      ds_row AuthMechanisms "$l" "$tp"
      [ $tp = yes ] && finding Medium Persistence "system.login.console mechanism $l" "Login authorization chain uses a third-party plugin"
    done
  fi
  return 0
}
