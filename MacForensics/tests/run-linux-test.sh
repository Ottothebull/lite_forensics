#!/bin/bash
# Smoke test on a non-Mac box: builds synthetic macOS user data and runs MacForensics against it.
# Optional: BASH_BIN=/path/to/bash-3.2 to test with the macOS bash version.
set -e
here=$(cd "$(dirname "$0")" && pwd); root=/tmp/mftest; out=/tmp/mftest-out
rm -rf "$root" "$out"
python3 "$here/make_fixtures.py" "$root/Users"
MF_USERS_ROOT="$root/Users" "${BASH_BIN:-bash}" "$here/../run-macforensics.sh" --timeline --output "$out" --no-rtr "$@"
for d in "$out"/*_*; do [ -d "$d" ] && case_dir="$d"; done
echo "--- browser history (expect 2026-11-29 12:00:00 for Safari/Chrome/Firefox, no 2026-09-01 rows):"
cat "$case_dir/data/Browsers_History.csv"
if grep -rq 'SECRET-COOKIE-VALUE\|FF-SECRET-VALUE\|MDoEEPgAAAB' "$case_dir" --exclude-dir=raw; then echo "FAIL: secret value leaked"; exit 1; else echo "OK: no cookie values / password blobs in parsed output"; fi
