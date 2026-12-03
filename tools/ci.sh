#!/usr/bin/env bash
# Local CI: unit tests, secret scan, then AEF self-checks.
set -euo pipefail
cd "$(dirname "$0")/.."

PYTHON="${PYTHON:-python3}"
if [[ -n "${AEF_BIN:-}" ]]; then
  AEF="$AEF_BIN"
elif command -v aef >/dev/null 2>&1; then
  AEF="$(command -v aef)"
else
  AEF="$HOME/.local/bin/aef"
fi

echo "== unit tests"
"$PYTHON" -m unittest discover -s tests -t . -v

echo "== offline connector bench"
"$PYTHON" tools/bench.py

echo "== evidence integrity"
"$PYTHON" tools/evidence.py verify

echo "== secret scan"
"$PYTHON" tools/secret_scan.py --all

echo "== aef audit"
"$AEF" --json audit

echo "== aef doctor"
"$AEF" --json doctor
