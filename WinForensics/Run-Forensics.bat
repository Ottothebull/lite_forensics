@echo off
REM WinForensics launcher - self-elevates and runs from the folder it lives in (e.g. USB stick)
setlocal EnableExtensions
cd /d "%~dp0"

net session >nul 2>&1
if %errorlevel% neq 0 (
  echo Requesting Administrator elevation...
  rem Preserve original args across UAC re-launch, including values with spaces.
  set "WF_ELEV_ARGS=%*"
  powershell -NoProfile -ExecutionPolicy Bypass -Command ^
    "$bat = '%~f0'; $raw = [Environment]::GetEnvironmentVariable('WF_ELEV_ARGS','Process'); $argList = @(); if (-not [string]::IsNullOrWhiteSpace($raw)) { $argList = [regex]::Matches($raw, '\"([^\"]*)\"|(\S+)') | ForEach-Object { if ($_.Groups[1].Success) { $_.Groups[1].Value } else { $_.Groups[2].Value } } }; Start-Process -FilePath $bat -Verb RunAs -ArgumentList $argList"
  exit /b
)

where pwsh >nul 2>&1
if %errorlevel%==0 (set PS=pwsh) else (set PS=powershell)
%PS% -NoProfile -ExecutionPolicy Bypass -File "%~dp0Invoke-WinForensics.ps1" %*
echo.
pause
