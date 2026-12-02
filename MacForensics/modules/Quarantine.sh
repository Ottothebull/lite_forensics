# Quarantine - LaunchServices QuarantineEventsV2 (download history incl. non-browser agents) per user
# shellcheck shell=bash
collect_Quarantine() {
  ds_init Events User Timestamp_UTC AgentName AgentBundleID DataURL OriginURL SenderName SenderAddress TypeNumber EventID
  if [ -z "$SQLITE" ]; then perm_err sqlite3 "sqlite3 not found"; return 0; fi
  local u home db c
  list_user_homes > "$STATE/tmp/homes.txt"
  while IFS="	" read -r u home; do
    db="$home/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2"
    [ -f "$db" ] || continue; can_read "$db" "$db ($u)" || continue
    c=$(copy_db "$db" "$STATE/tmp/q/$u") || continue
    sq_ds Events "$c" "SELECT datetime(LSQuarantineTimeStamp + 978307200, 'unixepoch'), LSQuarantineAgentName, LSQuarantineAgentBundleIdentifier, LSQuarantineDataURLString, LSQuarantineOriginURLString, LSQuarantineSenderName, LSQuarantineSenderAddress, LSQuarantineTypeNumber, LSQuarantineEventIdentifier FROM LSQuarantineEvent ORDER BY LSQuarantineTimeStamp DESC LIMIT $HIST_CAP" "$u"
    rm -rf "$STATE/tmp/q/$u"
  done < "$STATE/tmp/homes.txt"
  tl_from_ds Events 2 Quarantine "Downloaded (quarantine event)" "5+3" "=QuarantineEventsV2"
  awk "$AWK_CSV"'NR > 1 { parsecsv($0, f); print f[1] "\t" f[2] "\t" f[3] "\t" f[5] }' "$(ds_file Events)" | while IFS="	" read -r u ts ag url; do
    case "$url" in
      http://[0-9]*.[0-9]*.[0-9]*.[0-9]*/*|https://[0-9]*.[0-9]*.[0-9]*.[0-9]*/*|http://[0-9]*.[0-9]*.[0-9]*.[0-9]*:*|https://[0-9]*.[0-9]*.[0-9]*.[0-9]*:*) finding Medium Quarantine "$u $ts UTC: $url ($ag)" "Download from a bare IP address" ;;
      *cdn.discordapp.com*|*pastebin.com*|*transfer.sh*|*ngrok*|*mega.nz*|*anonfiles*|*file.io*|*temp.sh*|*bashupload*|*trycloudflare.com*) finding Medium Quarantine "$u $ts UTC: $url ($ag)" "Download from a file-sharing / tunnelling service often abused for payload delivery" ;;
    esac
  done
  return 0
}
