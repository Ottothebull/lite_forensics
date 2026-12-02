# Users - local accounts, admins, groups, sessions/login history, auto-login, sudoers, SSH keys
# shellcheck shell=bash
collect_Users() {
  ds_init Accounts User UID RealName Home Shell Hidden Admin SecureToken Created_UTC PasswordLastSet_UTC FailedLogins LastFailedLogin_UTC
  local u id rn home sh hid adm tok apd cr pls fl lfl now
  now=$(epoch_now)
  if have dscl; then
    dscl . -list /Users UniqueID 2>/dev/null > "$STATE/tmp/users.txt"
    while read -r u id; do
      rn=$(dscl . -read "/Users/$u" RealName 2>/dev/null | sed -n '2p;s/^RealName: //p' | head -1 | sed 's/^ *//')
      home=$(dscl . -read "/Users/$u" NFSHomeDirectory 2>/dev/null | sed -n 's/^NFSHomeDirectory: //p')
      sh=$(dscl . -read "/Users/$u" UserShell 2>/dev/null | sed -n 's/^UserShell: //p')
      hid=$(dscl . -read "/Users/$u" IsHidden 2>/dev/null | sed -n 's/^IsHidden: //p')
      adm=no; dsmemberutil checkmembership -U "$u" -G admin 2>/dev/null | grep -q "is a member" && adm=yes
      tok=""; cr=""; pls=""; fl=""; lfl=""
      if [ "$id" -ge 500 ] 2>/dev/null || [ "$id" = 0 ]; then
        tok=$(sysadminctl -secureTokenStatus "$u" 2>&1 | grep -o 'ENABLED\|DISABLED' | head -1)
        apd=$(dscl . -read "/Users/$u" accountPolicyData 2>/dev/null)
        cr=$(printf '%s\n' "$apd" | awk '/<key>creationTime<\/key>/{getline; gsub(/<[^>]*>|[ \t]/,""); print; exit}')
        pls=$(printf '%s\n' "$apd" | awk '/<key>passwordLastSetTime<\/key>/{getline; gsub(/<[^>]*>|[ \t]/,""); print; exit}')
        fl=$(printf '%s\n' "$apd" | awk '/<key>failedLoginCount<\/key>/{getline; gsub(/<[^>]*>|[ \t]/,""); print; exit}')
        lfl=$(printf '%s\n' "$apd" | awk '/<key>failedLoginTimestamp<\/key>/{getline; gsub(/<[^>]*>|[ \t]/,""); print; exit}')
        cr=$(epoch_to_utc "$cr"); pls=$(epoch_to_utc "$pls"); lfl=$(epoch_to_utc "$lfl")
      fi
      ds_row Accounts "$u" "$id" "$rn" "$home" "$sh" "$hid" "$adm" "$tok" "$cr" "$pls" "$fl" "$lfl"
      tl_add "$cr" Users "Account created" "$u (uid $id)" "dscl accountPolicyData"
      tl_add "$lfl" Users "Last failed login" "$u ($fl failed)" "dscl accountPolicyData"
      if [ "$id" = 0 ] && [ "$u" != root ]; then finding High Users "$u (uid 0)" "Non-root account with UID 0"; fi
      if [ "$id" -ge 500 ] 2>/dev/null; then
        [ "$hid" = 1 ] || [ "$hid" = yes ] && finding Medium Users "$u (uid $id)" "Hidden user account (IsHidden=1) with a regular UID"
        [ "$adm" = yes ] && finding Low Users "$u" "Local administrator account (verify it is expected)"
        case "$home" in /var/*|/private/*|/tmp/*|/Users/Shared*) finding Medium Users "$u home=$home" "Regular user with an unusual home directory" ;; esac
      fi
      if [ -n "$cr" ]; then local ce; ce=$(date -j -u -f '%Y-%m-%d %H:%M:%S' "$cr" +%s 2>/dev/null || date -u -d "$cr" +%s 2>/dev/null)
        [ -n "$ce" ] && [ $((now - ce)) -lt 2592000 ] && finding Medium Users "$u created $cr UTC" "Account created in the last 30 days"; fi
    done < "$STATE/tmp/users.txt"
  else
    awk -F: '{ printf "\"%s\",\"%s\",\"%s\",\"%s\",\"%s\",\"\",\"\",\"\",\"\",\"\",\"\",\"\"\n", $1, $3, $5, $6, $7 }' /etc/passwd >> "$(ds_file Accounts)"
  fi

  ds_init GroupMembers Group GID Members
  if have dscl; then
    dscl . -list /Groups PrimaryGroupID 2>/dev/null | while read -r g gid; do
      m=$(dscl . -read "/Groups/$g" GroupMembership 2>/dev/null | sed -n 's/^GroupMembership: //p')
      [ -n "$m" ] && ds_row GroupMembers "$g" "$gid" "$m"
    done
  fi
  local am; am=$(dscl . -read /Groups/admin GroupMembership 2>/dev/null | sed -n 's/^GroupMembership: //p')
  for u in $am; do case "$u" in root) ;; *) id "$u" >/dev/null 2>&1 || finding Medium Users "admin group member '$u'" "admin group references an account that does not exist locally" ;; esac; done

  capture who 15 who -a
  capture last 30 last
  ds_init LoginHistory User TTY Host LoginTime LogoutOrDuration
  last 2>/dev/null | awk '
    function q(s){ gsub(/"/,"\"\"",s); return "\"" s "\"" }
    NF >= 7 && $1 != "wtmp" && $1 != "" {
      u = $1; t = $2
      if ($3 ~ /^(Mon|Tue|Wed|Thu|Fri|Sat|Sun)$/) { h = ""; i = 3 } else { h = $3; i = 4 }
      lt = $i " " $(i+1) " " $(i+2) " " $(i+3); rest = ""
      for (k = i + 4; k <= NF; k++) rest = rest (rest == "" ? "" : " ") $k; sub(/^- /, "", rest)
      print q(u) "," q(t) "," q(h) "," q(lt) "," q(rest) }' | head -500 >> "$(ds_file LoginHistory)"

  ds_init LoginWindow Setting Value
  local lw=/Library/Preferences/com.apple.loginwindow.plist k v
  for k in autoLoginUser GuestEnabled lastUserName LoginwindowText SHOWFULLNAME DisableFDEAutoLogin LoginHook LogoutHook; do
    v=$(plist_raw "$lw" "$k"); [ -n "$v" ] && ds_row LoginWindow "$k" "$v"
  done
  [ -n "$(plist_raw "$lw" autoLoginUser)" ] && finding Medium Users "autoLoginUser=$(plist_raw "$lw" autoLoginUser)" "Automatic login is enabled"
  [ -e /etc/kcpassword ] && finding Medium Users "/etc/kcpassword" "Auto-login password file present (reversibly obfuscated password)"
  [ "$(plist_raw "$lw" GuestEnabled)" = true ] || [ "$(plist_raw "$lw" GuestEnabled)" = 1 ] && finding Low Users "Guest account" "Guest login is enabled"

  ds_init Sudoers File Line
  local f
  for f in /etc/sudoers /etc/sudoers.d/* /private/etc/sudoers.d/*; do
    [ -f "$f" ] || continue
    can_read "$f" || continue
    grep -v '^[[:space:]]*#' "$f" | grep -v '^[[:space:]]*$' | while IFS= read -r l; do
      ds_row Sudoers "$f" "$l"
      case "$l" in *NOPASSWD*) finding Medium Users "$f: $l" "sudo rule without password (NOPASSWD)" ;; esac
    done
    case "$f" in */sudoers.d/*) finding Low Users "$f" "Custom sudoers.d drop-in (mtime $(file_mtime_utc "$f") UTC)" ;; esac
  done

  ds_init SSHAuthorizedKeys User File KeyType Fingerprint Comment Modified_UTC
  list_user_homes | while IFS="	" read -r u home; do
    for f in "$home/.ssh/authorized_keys" "$home/.ssh/authorized_keys2"; do
      [ -f "$f" ] || continue; can_read "$f" || continue
      grep -v '^[[:space:]]*#' "$f" | grep -v '^[[:space:]]*$' | while IFS= read -r l; do
        local kt fp cm; kt=$(printf '%s' "$l" | grep -oE '(ssh|ecdsa|sk)-[A-Za-z0-9@.-]+' | head -1)
        fp=$(printf '%s\n' "$l" | ssh-keygen -lf - 2>/dev/null | awk '{print $2}')
        cm=$(printf '%s' "$l" | awk '{print $NF}')
        ds_row SSHAuthorizedKeys "$u" "$f" "$kt" "$fp" "$cm" "$(file_mtime_utc "$f")"
        [ "$u" = root ] && finding Medium Users "root authorized_keys: $cm" "SSH key grants direct root login"
      done
      finding Low Users "$f" "SSH authorized_keys present for $u (verify keys)"
    done
  done
}
