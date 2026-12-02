# SystemInfo - OS/hardware, boot/uptime, SIP, SSV, Gatekeeper, FileVault, Secure Boot, XProtect/MRT, update settings
# shellcheck shell=bash
collect_SystemInfo() {
  ds_init Info Item Value
  local v arch sip ssv gk fv sb xp xpr mrt bt
  arch=$(uname -m)
  ds_row Info ProductName "$(sw_vers -productName 2>/dev/null)"
  ds_row Info ProductVersion "$(sw_vers -productVersion 2>/dev/null)"
  ds_row Info BuildVersion "$(sw_vers -buildVersion 2>/dev/null)"
  ds_row Info Kernel "$(uname -a)"
  ds_row Info Architecture "$arch"
  ds_row Info Rosetta2 "$( [ -f /Library/Apple/usr/share/rosetta/rosetta ] && echo installed || echo no)"
  ds_row Info Model "$(sysctl -n hw.model 2>/dev/null)"
  ds_row Info CPU "$(sysctl -n machdep.cpu.brand_string 2>/dev/null)"
  ds_row Info MemoryBytes "$(sysctl -n hw.memsize 2>/dev/null)"
  ds_row Info SerialNumber "$(ioreg -rd1 -c IOPlatformExpertDevice 2>/dev/null | awk -F'"' '/IOPlatformSerialNumber/{print $4}')"
  ds_row Info HardwareUUID "$(ioreg -rd1 -c IOPlatformExpertDevice 2>/dev/null | awk -F'"' '/IOPlatformUUID/{print $4}')"
  ds_row Info ComputerName "$(scutil --get ComputerName 2>/dev/null)"
  ds_row Info LocalHostName "$(scutil --get LocalHostName 2>/dev/null)"
  ds_row Info HostName "$(hostname)"
  bt=$(sysctl -n kern.boottime 2>/dev/null | sed -n 's/.*sec = \([0-9]*\).*/\1/p'); bt=$(epoch_to_utc "$bt")
  ds_row Info BootTime_UTC "$bt"; tl_add "$bt" System "System boot" "kern.boottime" "sysctl"
  ds_row Info Uptime "$(uptime 2>/dev/null)"
  ds_row Info TimeZone "$(readlink /etc/localtime 2>/dev/null | sed 's#.*/zoneinfo/##')"
  ds_row Info CollectedAt_UTC "$(date -u '+%Y-%m-%d %H:%M:%S')"
  ds_row Info LocalUTCOffset "$LOCAL_OFF"
  if [ -e /var/db/.AppleSetupDone ]; then v=$(file_mtime_utc /var/db/.AppleSetupDone); ds_row Info SetupAssistantDone_UTC "$v"; tl_add "$v" System "Setup Assistant completed (OS install/first setup)" "/var/db/.AppleSetupDone" "mtime"; fi
  ds_row Info Firmware "$(system_profiler SPHardwareDataType 2>/dev/null | awk -F': ' '/System Firmware Version|Boot ROM Version/{print $2; exit}')"

  sip=$(csrutil status 2>&1 | head -5 | tr '\n' ' '); ds_row Info SIP "$sip"
  ssv=$(csrutil authenticated-root status 2>&1 | head -1); ds_row Info AuthenticatedRoot "$ssv"
  gk=$(spctl --status 2>&1 | head -1); ds_row Info Gatekeeper "$gk"
  fv=$(fdesetup status 2>&1 | head -2 | tr '\n' ' '); ds_row Info FileVault "$fv"
  if [ "$arch" = arm64 ]; then
    sb=$(with_timeout 20 bputil -d 2>&1 </dev/null | awk -F': ' '/Security Mode|Local Policy|Kext|Enabled/{printf "%s; ", $0}')
    [ -n "$sb" ] || sb="(bputil -d unavailable - check Startup Security Utility)"
  else
    sb=$(nvram 94b73556-2197-4702-82a8-3e1337dafbfb:AppleSecureBootPolicy 2>/dev/null | awk '{print $2}')
    case "$sb" in *%02*) sb="Full Security (T2)" ;; *%01*) sb="Medium Security (T2)" ;; *%00*) sb="No Security (T2)" ;; '') sb="n/a (no T2 chip or not readable)" ;; esac
  fi
  ds_row Info SecureBoot "$sb"
  local xpb=/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist
  xp=$(plist_raw "$xpb" CFBundleShortVersionString); ds_row Info XProtectVersion "${xp:-not found}"
  xpr=$(plist_raw /Library/Apple/System/Library/CoreServices/XProtect.app/Contents/Info.plist CFBundleShortVersionString); ds_row Info XProtectRemediatorVersion "${xpr:-not found}"
  mrt=$(plist_raw /Library/Apple/System/Library/CoreServices/MRT.app/Contents/Info.plist CFBundleShortVersionString); ds_row Info MRTVersion "${mrt:-not present (replaced by XProtect Remediator on macOS 13+)}"
  have xprotect && ds_row Info XProtectCLI "$(with_timeout 20 xprotect version 2>&1 | tr '\n' ' ')"
  [ -e "$xpb" ] && ds_row Info XProtectBundleModified_UTC "$(file_mtime_utc "$xpb")"
  local su=/Library/Preferences/com.apple.SoftwareUpdate.plist k
  for k in AutomaticCheckEnabled AutomaticDownload CriticalUpdateInstall ConfigDataInstall AutomaticallyInstallMacOSUpdates LastSuccessfulDate; do
    v=$(plist_raw "$su" "$k"); ds_row Info "SoftwareUpdate.$k" "$v"
  done
  capture system_profiler_hw_sw 120 system_profiler SPHardwareDataType SPSoftwareDataType
  capture csrutil 15 csrutil status
  capture softwareupdate_history 60 softwareupdate --history

  case "$sip" in *disabled*|*Custom\ Configuration*) finding High SystemInfo "SIP: $sip" "System Integrity Protection is disabled or customised" ;; esac
  case "$ssv" in *disabled*) finding High SystemInfo "Authenticated Root: $ssv" "Signed System Volume (authenticated root) disabled" ;; esac
  case "$gk" in *disabled*) finding High SystemInfo "Gatekeeper: $gk" "Gatekeeper assessments are disabled" ;; esac
  case "$fv" in *"FileVault is Off"*) finding Medium SystemInfo "FileVault: $fv" "FileVault disk encryption is off" ;; esac
  case "$sb" in *Reduced*|*Permissive*|*Medium\ Security*|*No\ Security*) finding Medium SystemInfo "Secure Boot: $sb" "Startup security is not Full Security" ;; esac
  [ "$(plist_raw "$su" CriticalUpdateInstall)" = false ] || [ "$(plist_raw "$su" CriticalUpdateInstall)" = 0 ] && finding Low SystemInfo "SoftwareUpdate CriticalUpdateInstall=false" "Automatic security responses / XProtect data updates disabled"
  [ "$IS_MAC" = 1 ] && [ -z "$xp" ] && finding Medium SystemInfo "XProtect" "XProtect bundle not found"
  return 0
}
