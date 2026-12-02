function Invoke-CollectorFirewall {
    $prof = Get-NetFirewallProfile -ErrorAction Stop | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction, LogAllowed, LogBlocked, LogFileName
    foreach ($p in $prof) { if (-not $p.Enabled -or [string]$p.Enabled -eq 'False') { Add-Finding High 'Firewall' $p.Name 'Firewall profile disabled' } }
    $rules = @()
    if (-not $Global:WF.Quick) {
        $rules = Get-NetFirewallRule -Enabled True -Direction Inbound -Action Allow -ErrorAction SilentlyContinue | Where-Object { $_.Group -eq $null -or $_.Group -eq '' } | ForEach-Object {
            $app = ($_ | Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue).Program; $pf = $_ | Get-NetFirewallPortFilter -ErrorAction SilentlyContinue
            [pscustomobject]@{ Name = $_.DisplayName; Profile = [string]$_.Profile; Program = $app; Protocol = $pf.Protocol; LocalPort = ($pf.LocalPort -join ',') } }
    }
    @{ Profiles = $prof; CustomInboundAllowRules = $rules }
}
