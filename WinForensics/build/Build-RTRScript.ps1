<#
.SYNOPSIS
  Builds rtr\Invoke-WinForensics-RTR.ps1: a single self-contained script (all modules inlined)
  for upload to CrowdStrike Falcon "Response Scripts & Files" and use with runscript -CloudFile.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\build\Build-RTRScript.ps1
#>
[CmdletBinding()]
param([string]$OutFile)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
if (-not $OutFile) { $OutFile = Join-Path (Join-Path $root 'rtr') 'Invoke-WinForensics-RTR.ps1' }
$main = [IO.File]::ReadAllText((Join-Path $root 'Invoke-WinForensics.ps1'))
$start = '#region WF-MODULES'; $end = '#endregion WF-MODULES'
$i = $main.IndexOf($start); $j = $main.IndexOf($end)
if ($i -lt 0 -or $j -lt $i) { throw "Module region markers not found in Invoke-WinForensics.ps1" }
$sb = New-Object System.Text.StringBuilder
[void]$sb.AppendLine("#region WF-MODULES (inlined by build\Build-RTRScript.ps1 on $((Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm')) UTC)")
[void]$sb.AppendLine('$WF_Inlined = $true')
$mods = Get-ChildItem -Path (Join-Path $root 'modules') -Filter '*.ps1' | Sort-Object Name
foreach ($f in $mods) {
    [void]$sb.AppendLine("# ===== module: $($f.Name) =====")
    [void]$sb.AppendLine([IO.File]::ReadAllText($f.FullName).TrimEnd())
}
$out = $main.Substring(0, $i) + $sb.ToString() + $main.Substring($j)
$out = ($out -replace "`r`n", "`n") -replace "`n", "`r`n"
$tokens = $null; $errs = $null
[void][System.Management.Automation.Language.Parser]::ParseInput($out, [ref]$tokens, [ref]$errs)
if ($errs -and $errs.Count) { $errs | ForEach-Object { Write-Warning ("Line {0}: {1}" -f $_.Extent.StartLineNumber, $_.Message) }; throw 'Generated script has parse errors - not written.' }
$dir = Split-Path -Parent $OutFile
if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir | Out-Null }
[IO.File]::WriteAllText($OutFile, $out, (New-Object System.Text.UTF8Encoding $true))
$h = (Get-FileHash -Algorithm SHA256 -Path $OutFile).Hash
Write-Host ("Built {0} ({1} modules, {2:n0} KB) SHA256={3}" -f $OutFile, $mods.Count, ((Get-Item $OutFile).Length / 1KB), $h)
