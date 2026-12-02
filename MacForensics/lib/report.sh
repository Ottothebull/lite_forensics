# MacForensics - HTML report, merges, manifest (bash 3.2 + awk)
# shellcheck shell=bash

csv_table() { # file [maxrows]
  local f="$1" max="${2:-500}"
  if [ ! -s "$f" ] || [ "$(wc -l < "$f")" -le 1 ]; then echo '<p class="muted">No data.</p>'; return; fi
  awk -v max="$max" "$AWK_CSV"'
    NR == 1 { nh = parsecsv($0, h); printf "<div class=\"tw\"><table><thead><tr>"; for (i = 1; i <= nh; i++) printf "<th>%s</th>", hesc(h[i]); printf "</tr></thead><tbody>"; next }
    NR - 1 <= max { n = parsecsv($0, f); printf "<tr>"; for (i = 1; i <= nh; i++) printf "<td>%s</td>", hesc(f[i]); printf "</tr>\n" }
    END { printf "</tbody></table></div>"; if (NR - 1 > max) printf "<p class=\"muted\">Showing %d of %d rows - see CSV/JSON in the data folder.</p>", max, NR - 1; print "" }' "$f"
}
html_esc() { printf '%s' "$1" | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g' -e 's/"/\&quot;/g'; }

merge_state() { # merge per-module findings / timeline / permission errors / status into data/
  { csv_line Severity Category Item Reason; cat "$STATE"/findings/*.csv 2>/dev/null; } > "$DATA/SuspiciousFindings.csv"
  { csv_line Module Target Error; cat "$STATE"/permerr/*.csv 2>/dev/null; } > "$DATA/PermissionErrors.csv"
  { csv_line Module Status Seconds Rows Note; for m in $ALL_MODULES; do [ -f "$STATE/status/$m.csv" ] && cat "$STATE/status/$m.csv"; done; } > "$CASE/collector_status.csv"
  if [ "$OPT_TIMELINE" = 1 ] || ls "$STATE"/timeline/*.csv >/dev/null 2>&1; then
    { csv_line Timestamp_UTC Source EventType Description Artifact
      cat "$STATE"/timeline/*.csv 2>/dev/null | grep '^"[0-9][0-9][0-9][0-9]-' | LC_ALL=C sort -r -u; } > "$CASE/timeline.csv"
  fi
}

build_report() {
  local out="$CASE/report.html" tlmax="${TIMELINE_MAX:-5000}"
  local nf hi me lo
  nf=$(( $(wc -l < "$DATA/SuspiciousFindings.csv") - 1 ))
  hi=$(grep -c '^"High"' "$DATA/SuspiciousFindings.csv"); me=$(grep -c '^"Medium"' "$DATA/SuspiciousFindings.csv"); lo=$(grep -c '^"Low"' "$DATA/SuspiciousFindings.csv")
  local css='body{font-family:-apple-system,Helvetica Neue,Arial,sans-serif;margin:20px;background:#f4f6f8;color:#222}h1{margin:0}.muted{color:#777}.cards{display:flex;flex-wrap:wrap;gap:8px}.card{background:#fff;border-radius:6px;padding:8px 12px;min-width:120px;box-shadow:0 1px 3px #0002;display:flex;flex-direction:column}.card span{font-size:22px;color:#0b5394}.card.err{border-left:4px solid #c00}.card.part{border-left:4px solid #e67e22}.sev{display:flex;gap:10px;margin:10px 0}.sev div{padding:10px 18px;border-radius:6px;color:#fff;font-size:18px}.h{background:#c0392b}.m{background:#e67e22}.l{background:#7f8c8d}table{border-collapse:collapse;width:100%;font-size:12px;background:#fff}th,td{border:1px solid #ddd;padding:3px 6px;text-align:left;vertical-align:top;word-break:break-word}th{background:#0b5394;color:#fff;position:sticky;top:0}.tw{max-height:500px;overflow:auto}tr.High td:first-child{background:#f5b7b1}tr.Medium td:first-child{background:#fad7a0}details{margin:4px 0}details.mod>summary{font-size:16px;font-weight:bold;background:#fff;padding:6px;cursor:pointer;border-radius:4px}details details{margin-left:16px}.errtxt{color:#c00}.warn{background:#fff6e9;border-left:5px solid #e67e22;padding:6px 12px}input,select{padding:4px;margin:4px 0}input{width:300px}#fnd td:nth-child(-n+2),#tl td:nth-child(-n+3){white-space:nowrap}code{background:#eef2f7;padding:1px 4px;border-radius:3px}'
  local js="function tlf(){var s=document.getElementById('tls').value,q=document.getElementById('tlq').value.toLowerCase();document.querySelectorAll('#tl tbody tr').forEach(function(r){r.style.display=((!s||r.getAttribute('data-s')==s)&&r.innerText.toLowerCase().indexOf(q)>-1)?'':'none'})}function flt(v){v=v.toLowerCase();document.querySelectorAll('#fnd tbody tr').forEach(function(r){r.style.display=r.innerText.toLowerCase().indexOf(v)>-1?'':'none'})}"
  {
    printf '<!DOCTYPE html><html><head><meta charset="utf-8"><title>MacForensics - %s</title><style>%s</style><script>%s</script></head><body>\n' "$(html_esc "$HOSTNAME_S")" "$css" "$js"
    echo '<h1>MacForensics Live Triage Report</h1>'
    printf '<p class="muted">Host: <b>%s</b> &middot; %s &middot; Run by: %s (sudo user: %s) &middot; Generated: %s &middot; Root: %s &middot; Full Disk Access: %s &middot; MacForensics %s</p>\n' \
      "$(html_esc "$HOSTNAME_S")" "$(html_esc "$OS_DESC")" "$(html_esc "$(id -un)")" "$(html_esc "${SUDO_USER:--}")" "$(date '+%Y-%m-%d %H:%M:%S %z')" "$IS_ROOT_TXT" "$FDA_TXT" "$MF_VERSION"
    [ "$IS_ROOT" = 1 ] || echo '<p class="errtxt"><b>Warning:</b> collected without root (sudo) - results are incomplete.</p>'
    [ "$HAS_FDA" = 1 ] || echo '<p class="warn"><b>Full Disk Access not detected.</b> TCC-protected data (Safari, TCC.db, Mail, Messages, some user Library folders, KnowledgeC) may be missing. See the Permission errors section and grant Full Disk Access to Terminal (or the RTR sensor) before re-running.</p>'
    echo '<h2>Summary</h2><div class="cards">'
    awk "$AWK_CSV"'NR > 1 { parsecsv($0, f); c = (f[2] == "Error") ? " err" : ((f[2] == "Partial") ? " part" : "")
      printf "<div class=\"card%s\"><b>%s</b><span>%s</span><small>%s &middot; %ss</small></div>", c, hesc(f[1]), hesc(f[4]), hesc(f[2]), hesc(f[3]) }' "$CASE/collector_status.csv"
    echo '</div>'
    printf '<h2>Suspicious findings (%s)</h2><div class="sev"><div class="h">High: %s</div><div class="m">Medium: %s</div><div class="l">Low: %s</div></div>\n' "$nf" "$hi" "$me" "$lo"
    echo '<p class="muted">Heuristic indicators only - each requires analyst verification.</p><input placeholder="Filter findings..." onkeyup="flt(this.value)">'
    echo '<div class="tw"><table id="fnd"><thead><tr><th>Severity</th><th>Category</th><th>Item</th><th>Reason</th></tr></thead><tbody>'
    awk "$AWK_CSV"'NR > 1 { parsecsv($0, f); o = (f[1] == "High") ? 0 : ((f[1] == "Medium") ? 1 : 2)
      printf "%d\t%s\t<tr class=\"%s\"><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>\n", o, f[2], hesc(f[1]), hesc(f[1]), hesc(f[2]), hesc(f[3]), hesc(f[4]) }' "$DATA/SuspiciousFindings.csv" | LC_ALL=C sort -t "	" -k1,1n -k2,2 | cut -f3-
    echo '</tbody></table></div>'
    local npe; npe=$(( $(wc -l < "$DATA/PermissionErrors.csv") - 1 ))
    printf '<h2>Permission errors (%s)</h2><p class="muted">Items that could not be read (not root, no Full Disk Access, or SIP-protected). Missing data is not evidence of absence.</p>' "$npe"
    if [ "$npe" -gt 0 ]; then csv_table "$DATA/PermissionErrors.csv" 500; fi
    if [ -f "$CASE/timeline.csv" ]; then
      local ntl; ntl=$(( $(wc -l < "$CASE/timeline.csv") - 1 ))
      printf '<h2>Timeline (%s events)</h2><details class="mod" open><summary>Timeline (UTC)</summary><select id="tls" onchange="tlf()"><option value="">All sources</option>' "$ntl"
      awk "$AWK_CSV"'NR > 1 { parsecsv($0, f); print f[2] }' "$CASE/timeline.csv" | LC_ALL=C sort -u | while IFS= read -r s; do printf '<option>%s</option>' "$(html_esc "$s")"; done
      echo '</select> <input id="tlq" placeholder="Search timeline..." onkeyup="tlf()">'
      [ "$ntl" -gt "$tlmax" ] && printf '<p class="muted">Showing newest %s of %s events - full timeline in timeline.csv.</p>' "$tlmax" "$ntl"
      echo '<div class="tw"><table id="tl"><thead><tr><th>Timestamp (UTC)</th><th>Source</th><th>Event</th><th>Description</th><th>Artifact</th></tr></thead><tbody>'
      awk -v max="$tlmax" "$AWK_CSV"'NR > 1 && NR - 1 <= max { parsecsv($0, f); printf "<tr data-s=\"%s\"><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>\n", hesc(f[2]), hesc(f[1]), hesc(f[2]), hesc(f[3]), hesc(f[4]), hesc(f[5]) }' "$CASE/timeline.csv"
      echo '</tbody></table></div></details>'
    fi
    if ls "$DATA"/Browsers_*.csv >/dev/null 2>&1; then
      echo '<h2>Browsers</h2><p class="muted">Privacy: cookie values, passwords, payment-card data and session tokens are <b>not</b> collected. Cookie and login tables are metadata only. Raw DB copies in <code>browsers/raw/</code> (if present) may contain secrets or URLs with tokens &mdash; treat as sensitive evidence.</p>'
      local k f seen=" "
      for k in Inventory Extensions Downloads History Searches Settings Cookies Logins TopSites Profiles RawCopies Status; do
        f="$DATA/Browsers_$k.csv"; [ -f "$f" ] || continue; seen="$seen$k "
        case "$k" in Inventory|Extensions|Downloads|History) o=' open' ;; *) o='' ;; esac
        printf '<details%s><summary>%s (%s)</summary>' "$o" "$k" "$(( $(wc -l < "$f") - 1 ))"; csv_table "$f" 500; echo '</details>'
      done
      for f in "$DATA"/Browsers_*.csv; do k=$(basename "$f" .csv); k=${k#Browsers_}; case "$seen" in *" $k "*) continue ;; esac
        printf '<details><summary>%s (%s)</summary>' "$(html_esc "$k")" "$(( $(wc -l < "$f") - 1 ))"; csv_table "$f" 500; echo '</details>'; done
      printf '<details open><summary>Browser findings</summary>'
      { head -1 "$DATA/SuspiciousFindings.csv"; grep '^"[A-Za-z]*","Browsers"' "$DATA/SuspiciousFindings.csv"; } > "$STATE/tmp/bf.csv"; csv_table "$STATE/tmp/bf.csv" 500; rm -f "$STATE/tmp/bf.csv"
      echo '</details>'
    fi
    echo '<h2>Collector details</h2>'
    awk "$AWK_CSV"'NR > 1 { parsecsv($0, f); print f[1] "\t" f[2] "\t" f[3] "\t" f[5] }' "$CASE/collector_status.csv" | while IFS="	" read -r m st sec note; do
      [ "$m" = Browsers ] && continue
      printf '<details class="mod"><summary>%s <small>[%s, %ss]</small></summary>' "$m" "$st" "$sec"
      [ -n "$note" ] && printf '<p class="muted">%s</p>' "$(html_esc "$note")"
      for f in "$DATA/${m}"_*.csv; do [ -f "$f" ] || continue; k=$(basename "$f" .csv); k=${k#"${m}"_}
        printf '<details><summary>%s (%s)</summary>' "$(html_esc "$k")" "$(( $(wc -l < "$f") - 1 ))"; csv_table "$f" 500; echo '</details>'; done
      if [ -d "$CASE/raw/$m" ]; then printf '<p class="muted">Raw command output: raw/%s/ (%s files)</p>' "$m" "$(ls "$CASE/raw/$m" | wc -l | tr -d ' ')"; fi
      echo '</details>'
    done
    echo '</body></html>'
  } > "$out"
}

write_manifest() {
  ( cd "$CASE" && find . -type f ! -name manifest_sha256.txt ! -path './state/*' | LC_ALL=C sort | while IFS= read -r f; do printf '%s  %s\n' "$(sha256_file "$f")" "${f#./}"; done ) > "$CASE/manifest_sha256.txt"
}
