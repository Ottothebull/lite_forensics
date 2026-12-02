# macOS helpers

Read-only scripts for macOS hosts (separate from the Windows WinForensics collectors).

## list-scheduled-tasks.sh
Inventory of launchd jobs, crontabs, periodic scripts, login items, Shortcuts, and Automator folder actions.

```bash
sudo bash list-scheduled-tasks.sh
```

Writes `scheduled_tasks_<host>_<timestamp>.txt` in the current directory. Without sudo, sections that need elevated access are noted.
