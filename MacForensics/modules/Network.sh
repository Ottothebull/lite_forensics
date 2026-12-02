# Network - sockets with owning process, listeners, interfaces, routes, ARP, DNS, hosts, proxies, known Wi-Fi
# shellcheck shell=bash
collect_Network() {
  local t="$STATE/tmp/net.$$"
  ds_init Connections Proto Local Remote State PID Process User Path
  ps -axo pid=,comm= > "$t.ps" 2>/dev/null || ps -eo pid=,comm= > "$t.ps"
  if have lsof; then
    with_timeout 120 lsof -nP -i -FpcLftPnT > "$t.lsof" 2>"$t.err"
    [ -s "$t.err" ] && is_perm_msg "$(cat "$t.err")" && perm_err "lsof -i" "$(head -c 300 "$t.err")"
    awk "
      FILENAME == ARGV[1] { p = \$1; \$1 = \"\"; sub(/^ +/, \"\"); path[p] = \$0; next }
      function q(s) { gsub(/\"/, \"\\\"\\\"\", s); return \"\\\"\" s \"\\\"\" }
      function emit() { if (n == \"\") return; split(n, a, \"->\"); print q(P) \",\" q(a[1]) \",\" q(a[2]) \",\" q(T) \",\" q(pid) \",\" q(c) \",\" q(L) \",\" q(path[pid]); n = \"\"; T = \"\" }
      /^p/ { emit(); pid = substr(\$0, 2); next }
      /^c/ { c = substr(\$0, 2); next }
      /^L/ { L = substr(\$0, 2); next }
      /^f/ { emit(); next }
      /^P/ { P = substr(\$0, 2); next }
      /^n/ { n = substr(\$0, 2); next }
      /^TST=/ { T = substr(\$0, 5); next }
      END { emit() }" "$t.ps" "$t.lsof" >> "$(ds_file Connections)"
  else perm_err lsof "lsof not available"; fi
  { head -1 "$(ds_file Connections)"; grep '"LISTEN"' "$(ds_file Connections)"; awk -F'","' '$1=="\"UDP" && $3=="" ' "$(ds_file Connections)"; } > "$(ds_file Listening)"

  # heuristics on sockets
  awk "$AWK_CSV"'NR > 1 { parsecsv($0, f); print f[1] "\t" f[2] "\t" f[3] "\t" f[4] "\t" f[5] "\t" f[6] "\t" f[8] }' "$(ds_file Connections)" > "$t.c"
  local _pr lo re st pid cm pa base port
  while IFS="	" read -r _pr lo re st pid cm pa; do
    base=$(basename "${pa:-$cm}")
    if [ -n "$re" ] && [ "$st" = ESTABLISHED ]; then
      case "$base" in sh|bash|zsh|dash|osascript|python*|perl*|ruby|nc|ncat|socat|curl|wget|telnet)
        case "$re" in 127.0.0.1:*|\[::1\]:*) ;; *) finding Medium Network "$base (pid $pid) -> $re" "Shell/scripting interpreter or network utility with an established outbound connection" ;; esac ;;
      esac
      port="${re##*:}"
      case "$port" in 4444|1337|31337|6666|6667|6697|5555|12345|9001|9050|9150|8888) finding Medium Network "$cm (pid $pid) -> $re" "Connection to a port commonly used by C2, IRC, Tor or reverse shells" ;; esac
    fi
    if [ "$st" = LISTEN ]; then
      case "$lo" in \*:*|0.0.0.0:*|\[::\]:*)
        if [ -n "$pa" ] && ! is_apple_path "$pa"; then finding Low Network "$cm (pid $pid) listening on $lo" "Non-Apple process listening on all interfaces"; fi ;; esac
      port="${lo##*:}"
      case "$port" in 4444|1337|31337|5555|12345|9001) finding Medium Network "$cm (pid $pid) listening on $lo" "Listener on a port commonly used by backdoors" ;; esac
    fi
  done < "$t.c"

  capture ifconfig 30 ifconfig -a
  capture routes 30 netstat -rn
  capture arp 30 arp -an
  capture netstat_all 60 netstat -anv
  capture dns_scutil 30 scutil --dns
  capture proxy_scutil 30 scutil --proxy
  capture network_services 30 networksetup -listallnetworkservices
  capture hardware_ports 30 networksetup -listallhardwareports
  capture resolv_conf 10 cat /etc/resolv.conf
  ds_init Interfaces Interface Status IPv4 IPv6 MAC
  ifconfig -a 2>/dev/null | awk '
    function q(s){ gsub(/"/,"\"\"",s); return "\"" s "\"" }
    function out(){ if (i != "") print q(i) "," q(st) "," q(v4) "," q(v6) "," q(mac) }
    /^[a-z0-9]+:/ { out(); i = $1; sub(/:$/, "", i); st = ""; v4 = ""; v6 = ""; mac = ""; next }
    $1 == "inet" { v4 = v4 (v4 == "" ? "" : " ") $2 } $1 == "inet6" { v6 = v6 (v6 == "" ? "" : " ") $2 }
    $1 == "ether" { mac = $2 } $1 == "status:" { st = $2 } END { out() }' >> "$(ds_file Interfaces)"
  ds_init ARP IP MAC Interface
  arp -an 2>/dev/null | awk '{ ip = $2; gsub(/[()]/, "", ip); printf "\"%s\",\"%s\",\"%s\"\n", ip, $4, $6 }' >> "$(ds_file ARP)"
  ds_init DNSServers Resolver Nameserver
  scutil --dns 2>/dev/null | awk '/^resolver/{r=$0} /nameserver\[/{ printf "\"%s\",\"%s\"\n", r, $3 }' | sort -u >> "$(ds_file DNSServers)"

  ds_init Hosts IP Names
  if [ -r /etc/hosts ]; then
    cp /etc/hosts "$CASE/raw/Network/hosts.txt" 2>/dev/null
    local ip names
    grep -v '^[[:space:]]*#' /etc/hosts | grep -v '^[[:space:]]*$' | while read -r ip names; do
      names="${names%%#*}"; ds_row Hosts "$ip" "$names"
      case "$ip $names" in "127.0.0.1 localhost"|"255.255.255.255 broadcasthost"|"::1 localhost"|"fe80::1%lo0 localhost") ;;
        *) finding Medium Network "hosts: $ip $names" "Custom /etc/hosts entry (redirection / blocking of security updates?)" ;; esac
    done
  fi

  ds_init Proxy Key Value
  scutil --proxy 2>/dev/null | awk -F' : ' 'NF==2 { k=$1; gsub(/^ +/,"",k); printf "\"%s\",\"%s\"\n", k, $2 }' >> "$(ds_file Proxy)"
  local pe; pe=$(grep -E '"(HTTPEnable|HTTPSEnable|SOCKSEnable|ProxyAutoConfigEnable)","1"' "$(ds_file Proxy)" | tr '\n' ' ')
  [ -n "$pe" ] && finding Medium Network "System proxy: $pe" "System-wide proxy/PAC/SOCKS is configured (possible traffic interception)"

  ds_init WifiKnownNetworks SSID AddedAt_UTC JoinedByUserAt_UTC LastJoined_UTC
  local wk=/Library/Preferences/com.apple.wifi.known-networks.plist
  if [ -e "$wk" ] && can_read "$wk"; then
    plist_xml "$wk" | awk '
      function q(s){ gsub(/"/,"\"\"",s); return "\"" s "\"" }
      function iso(s){ sub(/T/, " ", s); sub(/Z$/, "", s); return s }
      { l = $0; sub(/^[ \t]+/, "", l) }
      l ~ /^<dict>/ { d++; next } l ~ /^<\/dict>/ { if (d == 2 && ssid != "") print q(ssid) "," q(A["AddedAt"]) "," q(A["JoinedByUserAt"]) "," q(A["JoinedBySystemAt"]); if (d == 2) { ssid = ""; delete A } d--; next }
      l ~ /^<key>/ { k = l; sub(/^<key>/, "", k); sub(/<\/key>.*/, "", k); if (d == 1 && k ~ /^wifi\.network\.ssid\./) { ssid = substr(k, 19) } next }
      l ~ /^<date>/ && d == 2 { v = l; sub(/^<date>/, "", v); sub(/<\/date>.*/, "", v); A[k] = iso(v) }' >> "$(ds_file WifiKnownNetworks)"
    tl_from_ds WifiKnownNetworks 2 Network "Wi-Fi network added" 1 "=$wk"
  fi
  rm -f "$t".*
}
