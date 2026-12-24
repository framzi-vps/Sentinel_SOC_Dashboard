#!/usr/bin/env bash
# Run every test file in its own process (modules share core.db's module-level DB path). Network is not needed.
# Exits non-zero if ANY suite fails (each suite's own exit status is checked, not the output of `tail`).
set -u -o pipefail
export SENTINEL_TEST=1   # core/db.py refuses to open data/soc.db while this is set
cd "$(dirname "$0")/.." || exit 2
PY=.venv/bin/python; rc=0; failed=()
LOG=$(mktemp -d); trap 'rm -rf "$LOG"' EXIT
run(){  # run <name> <cmd...>
  local name=$1; shift
  if "$@" >"$LOG/$name.log" 2>&1; then echo "PASS  $name  ($(tail -1 "$LOG/$name.log"))"
  else echo "FAIL  $name"; sed 's/^/      /' "$LOG/$name.log" | tail -25; rc=1; failed+=("$name"); fi
}
for t in detectors logins phishing overview_ui w8_ui; do run "$t" "$PY" -m unittest "tests.test_$t"; done
for t in connections intel sniffer setup_capture soc_launcher db_guard alert_history persistence simulator; do run "$t" "$PY" "tests/test_$t.py"; done
# Live data must never contain test fixtures (2026-12-21 incident).
n=$("$PY" -c "import sqlite3;c=sqlite3.connect('file:data/soc.db?mode=ro',uri=True);print(c.execute(\"SELECT COUNT(*) FROM events WHERE source='test'\").fetchone()[0])" 2>/dev/null || echo 0)
if [ "$n" != 0 ]; then echo "FAIL  live-db: $n source='test' rows found in data/soc.db"; rc=1; failed+=("live-db"); else echo "PASS  live-db  (no test rows)"; fi
[ $rc = 0 ] && echo "ALL PASSED" || echo "FAILED: ${failed[*]}"
exit $rc
