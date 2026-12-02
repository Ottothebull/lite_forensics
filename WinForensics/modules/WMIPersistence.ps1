function Invoke-CollectorWMIPersistence {
    $ns = 'root\subscription'
    $filters = Get-CimInstance -Namespace $ns -ClassName __EventFilter -ErrorAction Stop | Select-Object Name, Query, QueryLanguage, EventNamespace
    $consumers = Get-CimInstance -Namespace $ns -ClassName __EventConsumer -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Class = $_.CimClass.CimClassName; Name = $_.Name; CommandLine = $_.CommandLineTemplate; Executable = $_.ExecutablePath; Script = $_.ScriptText } }
    $bind = Get-CimInstance -Namespace $ns -ClassName __FilterToConsumerBinding -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Filter = [string]$_.Filter; Consumer = [string]$_.Consumer } }
    foreach ($c in $consumers) { if ($c.Name -notin 'SCM Event Log Consumer','BVTConsumer') { Add-Finding High 'WMI' "$($c.Class): $($c.Name)" "WMI event consumer: $($c.CommandLine)$($c.Script)" } }
    @{ Filters = $filters; Consumers = $consumers; Bindings = $bind }
}
