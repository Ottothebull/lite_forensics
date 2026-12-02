function Invoke-CollectorNetwork {
    $pn = @{}; Get-Process -ErrorAction SilentlyContinue | ForEach-Object { $pn[$_.Id] = $_.ProcessName }
    $tcp = Get-NetTCPConnection -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Proto = 'TCP'; LocalAddress = $_.LocalAddress; LocalPort = $_.LocalPort; RemoteAddress = $_.RemoteAddress; RemotePort = $_.RemotePort; State = [string]$_.State; PID = $_.OwningProcess; Process = $pn[[int]$_.OwningProcess]; Created = $_.CreationTime } }
    $udp = Get-NetUDPEndpoint -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Proto = 'UDP'; LocalAddress = $_.LocalAddress; LocalPort = $_.LocalPort; PID = $_.OwningProcess; Process = $pn[[int]$_.OwningProcess] } }
    $listen = $tcp | Where-Object State -eq 'Listen'
    foreach ($c in $tcp | Where-Object { $_.State -eq 'Established' -and $_.RemotePort -in 4444, 1337, 31337, 6667, 5555, 8888 }) { Add-Finding Medium 'Network' "$($c.Process) -> $($c.RemoteAddress):$($c.RemotePort)" 'Connection to commonly-abused port' }
    foreach ($c in $tcp | Where-Object { $_.State -eq 'Established' -and $_.Process -match '^(?i)(powershell|pwsh|rundll32|regsvr32|mshta|wscript|cscript|cmd)$' }) { Add-Finding High 'Network' "$($c.Process) ($($c.PID))" "Scripting/LOLBin with outbound connection to $($c.RemoteAddress):$($c.RemotePort)" }
    $dns = @(); try { $dns = Get-DnsClientCache -ErrorAction Stop | Select-Object Entry, RecordName, Type, Status, TimeToLive, Data } catch {}
    $arp = Get-NetNeighbor -ErrorAction SilentlyContinue | Where-Object State -ne 'Unreachable' | Select-Object InterfaceAlias, IPAddress, LinkLayerAddress, State
    $ip = Get-NetIPConfiguration -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Interface = $_.InterfaceAlias; IPv4 = ($_.IPv4Address.IPAddress -join ','); Gateway = ($_.IPv4DefaultGateway.NextHop -join ','); DNS = ($_.DNSServer.ServerAddresses -join ',') } }
    $hostsFile = "$env:SystemRoot\System32\drivers\etc\hosts"
    $hosts = Get-Content $hostsFile -ErrorAction SilentlyContinue | Where-Object { $_ -match '\S' -and $_ -notmatch '^\s*#' } | ForEach-Object { [pscustomobject]@{ Entry = $_.Trim() } }
    foreach ($h in $hosts) { if ($h.Entry -notmatch '(?i)localhost') { Add-Finding Medium 'Network' 'hosts file' "Custom entry: $($h.Entry)" } }
    $proxy = foreach ($h in Get-UserHiveRoots) { $p = Get-ItemProperty "$($h.Root)\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ErrorAction SilentlyContinue; if ($p) { [pscustomobject]@{ User = $h.User; ProxyEnable = $p.ProxyEnable; ProxyServer = $p.ProxyServer; AutoConfigURL = $p.AutoConfigURL } } }
    @{ TCP = $tcp; UDP = $udp; Listening = $listen; DNSCache = $dns; ARP = $arp; IPConfig = $ip; HostsFile = $hosts; Proxy = $proxy }
}
