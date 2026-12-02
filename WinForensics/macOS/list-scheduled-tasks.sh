#!/bin/bash
# macOS scheduled task inventory (read-only). Run: bash list-scheduled-tasks.sh  (use sudo for root crontab / full system data)
OUT="scheduled_tasks_$(hostname -s)_$(date +%Y%m%d_%H%M%S).txt"
exec > >(tee "$OUT") 2>&1
hr(){ printf '\n==== %s ====\n' "$1"; }
hr "System"; sw_vers; uname -a; echo "Running as: $(id -un) (uid $(id -u))"

parse_plist(){
  local f="$1"
  local label prog args sched
  label=$(/usr/libexec/PlistBuddy -c "Print :Label" "$f" 2>/dev/null)
  prog=$(/usr/libexec/PlistBuddy -c "Print :Program" "$f" 2>/dev/null)
  args=$(plutil -extract ProgramArguments json -o - "$f" 2>/dev/null)
  sched=""
  for k in StartInterval StartCalendarInterval WatchPaths QueueDirectories StartOnMount RunAtLoad KeepAlive; do
    v=$(plutil -extract "$k" json -o - "$f" 2>/dev/null) && sched+="$k=$v; "
  done
  echo "- File:     $f"
  echo "  Label:    ${label:-<none>}"
  [ -n "$prog" ] && echo "  Program:  $prog"
  [ -n "$args" ] && echo "  Args:     $args"
  echo "  Schedule: ${sched:-<on demand only>}"
}

for d in "$HOME/Library/LaunchAgents" "$HOME/Library/LaunchDaemons" /Library/LaunchAgents /Library/LaunchDaemons /System/Library/LaunchAgents /System/Library/LaunchDaemons; do
  hr "launchd plists: $d"
  if [ ! -d "$d" ]; then echo "(does not exist)"; continue; fi
  if [ ! -r "$d" ]; then echo "(not readable - needs sudo)"; continue; fi
  shopt -s nullglob; files=("$d"/*.plist); shopt -u nullglob
  echo "${#files[@]} plist(s)"
  for f in "${files[@]}"; do parse_plist "$f"; done
done

hr "launchctl list (current user: PID, last exit status, label)"; launchctl list
hr "launchctl list (system domain)"
if [ "$(id -u)" -eq 0 ]; then launchctl list; else sudo -n launchctl list 2>/dev/null || echo "(needs sudo)"; fi

hr "crontab -l (current user)"; crontab -l 2>&1
hr "crontab -l (root)"; if [ "$(id -u)" -eq 0 ]; then crontab -l -u root 2>&1; else sudo -n crontab -l -u root 2>/dev/null || echo "(needs sudo)"; fi
hr "/usr/lib/cron/tabs (all user crontabs)"; ls -la /usr/lib/cron/tabs 2>&1
hr "/etc/crontab"; cat /etc/crontab 2>&1

hr "periodic maintenance"; cat /etc/defaults/periodic.conf 2>/dev/null | grep -E 'enable=' | head -50
for p in daily weekly monthly; do echo "-- /etc/periodic/$p"; ls -la /etc/periodic/$p 2>&1; done
hr "at jobs"; atq 2>&1

hr "Login items / background items (macOS 13+)"
if [ "$(id -u)" -eq 0 ]; then sfltool dumpbtm 2>&1; else echo "(sfltool dumpbtm needs sudo)"; fi
osascript -e 'tell application "System Events" to get the name of every login item' 2>&1

hr "Shortcuts automations"; echo "Personal automations aren't exposed via CLI. Installed shortcuts:"; shortcuts list 2>&1
hr "Calendar alarms that open files/scripts"; echo "Not readable from the command line; check Calendar.app event alerts manually."
hr "Automator Folder Actions"; ls -la "$HOME/Library/Workflows/Applications/Folder Actions" "$HOME/Library/Scripts/Folder Action Scripts" 2>&1

echo; echo "Saved to $OUT"
