# ShellHistory - zsh/bash/sh/python/node/mysql/psql histories per user (incl. root); raw copies hashed
# shellcheck shell=bash
collect_ShellHistory() {
  ds_init Commands User File LineNo Timestamp_UTC Command
  ds_init Files User File SizeBytes Modified_UTC SHA256 Lines
  local u home f rel dest
  list_user_homes > "$STATE/tmp/homes.txt"
  grep -q "^root	" "$STATE/tmp/homes.txt" || { [ -d /var/root ] && printf 'root\t/var/root\n' >> "$STATE/tmp/homes.txt"; }
  while IFS="	" read -r u home; do
    for f in "$home"/.zsh_history "$home"/.bash_history "$home"/.sh_history "$home"/.python_history "$home"/.node_repl_history "$home"/.mysql_history "$home"/.psql_history "$home"/.zsh_sessions/*.history "$home"/.bash_sessions/*.history "$home"/.local/share/fish/fish_history; do
      [ -f "$f" ] || continue; can_read "$f" "$f ($u)" || continue
      rel="${f#"$home"/}"; dest="$CASE/shellhistory/$u/$(printf '%s' "$rel" | tr '/' '_')"
      mkdir -p "$CASE/shellhistory/$u"; cp -p "$f" "$dest" 2>/dev/null
      ds_row Files "$u" "$f" "$(file_stat "$f" | cut -d'|' -f4)" "$(file_mtime_utc "$f")" "$(sha256_file "$f")" "$(wc -l < "$f" | tr -d ' ')"
      LC_ALL=C tail -n "$HIST_CAP" "$f" | LC_ALL=C awk -v u="$u" -v fn="$f" "$AWK_TIME"'
        function q(s){ gsub(/[[:cntrl:]]/, " ", s); gsub(/"/, "\"\"", s); return "\"" s "\"" }
        { ts = ""; cmd = $0
          if (cmd ~ /^: [0-9]+:[0-9]+;/) { e = cmd; sub(/^: /, "", e); sub(/:.*/, "", e); ts = utc(e + 0); sub(/^: [0-9]+:[0-9]+;/, "", cmd) }
          else if (cmd ~ /^#[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]+$/) { pend = utc(substr(cmd, 2) + 0); next }
          else if (cmd ~ /^- cmd: /) { sub(/^- cmd: /, "", cmd) }
          else if (cmd ~ /^  when: [0-9]+$/) { next }
          if (ts == "" && pend != "") { ts = pend; pend = "" }
          if (cmd == "") next
          print q(u) "," q(fn) "," q(NR) "," q(ts) "," q(cmd) }' >> "$(ds_file Commands)"
    done
  done < "$STATE/tmp/homes.txt"
  tl_from_ds Commands 4 ShellHistory "Shell command" 5 2
  grep -Ei "$SUSP_CMD_RE" "$(ds_file Commands)" | head -200 | awk "$AWK_CSV"'{ parsecsv($0, f); print f[1] "\t" f[2] "\t" f[4] "\t" f[5] }' | while IFS="	" read -r u fn ts cmd; do
    case "$cmd" in *dump-keychain*|*"csrutil disable"*|*"spctl --master-disable"*|*"spctl --global-disable"*|*/dev/tcp/*|*"bash -i"*|*"nc -e"*|*"find-generic-password"*-w*) sev=High ;; *) sev=Medium ;; esac
    finding "$sev" ShellHistory "$u: $cmd${ts:+ ($ts UTC)}" "Suspicious command in shell history ($(basename "$fn"))"
  done
  return 0
}
