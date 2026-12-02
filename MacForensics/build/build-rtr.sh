#!/bin/bash
# Build a single-file MacForensics script for CrowdStrike Falcon RTR (runscript -CloudFile) or any one-file deployment.
# Inlines lib/*.sh and modules/*.sh between the #@@INCLUDE_BEGIN / #@@INCLUDE_END markers of run-macforensics.sh.
set -e
cd "$(dirname "$0")/.."
out="rtr/macforensics-rtr.sh"
mkdir -p rtr
{
  sed -n '1,/^#@@INCLUDE_BEGIN/p' run-macforensics.sh | sed '$d'
  echo "# ===== inlined libraries and modules (built $(date -u '+%Y-%m-%d %H:%M:%S') UTC) ====="
  for f in lib/*.sh modules/*.sh; do echo "# ----- $f -----"; cat "$f"; echo; done
  echo "# ===== end inlined ====="
  sed -n '/^#@@INCLUDE_END/,$p' run-macforensics.sh | sed '1d'
} > "$out"
chmod 755 "$out"
bash -n "$out"
echo "Built $out ($(wc -c < "$out" | tr -d ' ') bytes, sha256 $( (shasum -a 256 "$out" 2>/dev/null || sha256sum "$out") | cut -d' ' -f1))"
