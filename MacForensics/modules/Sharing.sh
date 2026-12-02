# Sharing - file shares and remote services (SSH, Screen Sharing, ARD, Remote Apple Events, SMB/AFP, Internet Sharing, AirPlay receiver)
# shellcheck shell=bash
collect_Sharing() {
  ds_init Services Service Label LoadedOrListening Detail
  local ll; ll=$(launchctl list 2>/dev/null)
  capture launchctl_print_disabled 30 launchctl print-disabled system
  local net; net=$(netstat -an 2>/dev/null | grep LISTEN)
  _svc() { # name label port
    local name="$1" label="$2" port="$3" on=no det=""
    printf '%s\n' "$ll" | grep -q "[[:space:]]$label\$" && { on=yes; det="launchd job loaded"; }
    if [ -n "$port" ] && printf '%s\n' "$net" | grep -Eq "[.:]${port}[[:space:]]"; then on=yes; det="$det; listening on $port"; fi
    grep -q "\"$label\" => disabled\|\"$label\" => true" "$(raw_path launchctl_print_disabled)" 2>/dev/null && det="$det; disabled override"
    ds_row Services "$name" "$label" "$on" "$det"
    echo "$on"
  }
  local ssh scr ard rae smb afp
  ssh=$(_svc "Remote Login (SSH)" com.openssh.sshd 22)
  scr=$(_svc "Screen Sharing (VNC)" com.apple.screensharing 5900)
  ard=$(_svc "Remote Management (ARD)" com.apple.RemoteDesktop.agent 3283)
  rae=$(_svc "Remote Apple Events" com.apple.AEServer 3031)
  smb=$(_svc "File Sharing (SMB)" com.apple.smbd 445)
  afp=$(_svc "File Sharing (AFP)" com.apple.AppleFileServer 548)
  _svc "Internet Sharing" com.apple.InternetSharing "" >/dev/null
  _svc "Printer Sharing (CUPS)" org.cups.cupsd 631 >/dev/null
  _svc "AirPlay Receiver" com.apple.AirPlayXPCHelper 7000 >/dev/null
  [ "$ssh" = yes ] && finding Medium Sharing "Remote Login (SSH) enabled" "SSH server is enabled - check authorized_keys and /var/log for logins"
  [ "$scr" = yes ] && finding Medium Sharing "Screen Sharing enabled" "VNC/Screen Sharing is enabled"
  [ "$ard" = yes ] && finding Medium Sharing "Remote Management (ARD) enabled" "Apple Remote Desktop agent is enabled"
  [ "$rae" = yes ] && finding Medium Sharing "Remote Apple Events enabled" "Remote Apple Events allow remote AppleScript execution"
  [ "$smb" = yes ] || [ "$afp" = yes ] && finding Low Sharing "File sharing enabled" "SMB/AFP file sharing is enabled"
  ds_init Shares Name Path Detail
  if have sharing; then
    capture sharing_list 30 sharing -l
    awk '/^name:/{ n = $0; sub(/^name:[ \t]*/, "", n) } /^path:/{ p = $0; sub(/^path:[ \t]*/, "", p); printf "\"%s\",\"%s\",\"\"\n", n, p }' "$(raw_path sharing_list)" >> "$(ds_file Shares)"
  fi
  capture ard_settings 15 defaults read /Library/Preferences/com.apple.RemoteManagement
  capture ssh_config 10 cat /etc/ssh/sshd_config
  [ -d /etc/ssh/sshd_config.d ] && capture sshd_config_d 10 sh -c 'cat /etc/ssh/sshd_config.d/*'
  grep -Eiq '^[[:space:]]*PermitRootLogin[[:space:]]+yes' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/* 2>/dev/null && finding Medium Sharing "sshd PermitRootLogin yes" "SSH allows direct root login"
  capture smb_shares 15 smbutil statshares -a
  capture mounts 15 mount
  return 0
}
