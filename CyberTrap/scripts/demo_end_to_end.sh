#!/usr/bin/env bash
# Phase 7: complete end-to-end demonstration / completion test.
#
#   1. Save current database counts
#   2. Generate controlled activity from the test client
#   3. Export honeypot logs
#   4. Run the analysis pipeline
#   5. Show which records increased
#
# Usage:
#   ./scripts/demo_end_to_end.sh [scenario]   single client, legacy scenarios (default: all)
#   ./scripts/demo_end_to_end.sh attackers    six simultaneous lab attackers + source-IP report
set -euo pipefail
source "$(dirname "$0")/common.sh"
cd "$PROJECT_ROOT"
PY="$(python_bin)"
SCENARIO="${1:-all}"
BEFORE="$(mktemp)"
trap 'rm -f "$BEFORE"' EXIT

info "Step 1/5: current database counts"
if [ -f database/cybertrap.db ]; then
    "$PY" scripts/db_status.py --save "$BEFORE" >/dev/null
else
    echo "{}" > "$BEFORE"
fi

info "Step 2/5: generating controlled activity ($SCENARIO)"
if [ "$SCENARIO" = "attackers" ]; then
    ./scripts/simulate_attackers.sh --profile all
else
    ./scripts/simulate_attack.sh "$SCENARIO"
fi

info "Waiting for honeypots to flush their logs"
sleep 5

info "Step 3/5: exporting logs"
./scripts/export_logs.sh

info "Step 4/5: running the analysis pipeline"
./run_pipeline.sh

info "Step 5/5: comparing database counts"
"$PY" scripts/db_status.py --compare "$BEFORE"

if [ "$SCENARIO" = "attackers" ]; then
    info "Source-IP verification report for the run"
    "$PY" scripts/verify_lab_run.py || warn "Some attackers need attention (see the report above)"
fi

ok "Open the console: http://127.0.0.1:5173 (Flask must be running: python3 -m backend.app)"
