#!/usr/bin/env bash
# CyberTrap analysis pipeline.
#
# Turns exported honeypot logs into investigations. Safe to run repeatedly:
# every import is de-duplicated and every analysis step is recomputed.
#
# Usage:
#   ./run_pipeline.sh            analyse logs already in logs/
#   ./run_pipeline.sh --export   export logs from the containers first
#   ./run_pipeline.sh --quiet    print only the final summary (used by scripts/live_pipeline.sh)
set -euo pipefail

cd "$(dirname "$0")"

if [ -f venv/bin/activate ]; then
    # shellcheck disable=SC1091
    source venv/bin/activate
else
    echo "[WARN] venv not found; using system python3"
fi

EXPORT=0
QUIET=0
for arg in "$@"; do
    case "$arg" in
        --export) EXPORT=1 ;;
        --quiet) QUIET=1 ;;
        *) echo "Unknown option: $arg (use --export and/or --quiet)"; exit 2 ;;
    esac
done

# In quiet mode step output goes to /dev/null and only the summary is shown;
# errors still reach stderr and stop the pipeline (set -e).
exec 3>&1
if [ "$QUIET" = 1 ]; then
    exec 1>/dev/null
fi

if [ "$EXPORT" = 1 ]; then
    bash ./scripts/export_logs.sh
fi

step() { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }

BEFORE="$(mktemp)"
trap 'rm -f "$BEFORE"' EXIT
if [ -f database/cybertrap.db ]; then
    python3 scripts/db_status.py --save "$BEFORE" >/dev/null
else
    echo "{}" > "$BEFORE"
fi

step "Phase 1: schema, migrations and SSH event collection"
python3 -m backend.intelligence.setup_intelligence
python3 -m backend.migrations
python3 -m backend.collectors.collector

step "Phase 4: HTTP decoy events and adaptive deception assessment"
python3 -m backend.deception.deception_engine

step "Lab runs: attacker identities and session links"
python3 -m backend.collectors.lab_manifest

step "Phase 2: device fingerprinting and IP geolocation"
python3 -m backend.intelligence.intelligence_engine

step "Phase 2: attack chain reconstruction"
python3 -m backend.intelligence.attack_chain

step "Phase 2: behavioural fingerprinting and session similarity"
python3 -m backend.intelligence.behavior_engine

step "Phase 3: rule-based risk with evidence"
python3 -m backend.detection.rule_engine

step "Phase 3: machine learning anomaly detection"
if ! python3 -m backend.detection.ml_detector --check; then
    echo "[INFO] Model missing or built with another scikit-learn version; retraining on the synthetic dataset."
    python3 ml/train_model.py
fi
python3 -m backend.detection.ml_detector

step "Observed-attacker risk and risk history"
python3 -m backend.detection.attacker_risk

step "Administrator notifications (stored events only)"
python3 -m backend.notifications

if [ "$QUIET" = 1 ]; then
    python3 scripts/db_status.py --compare "$BEFORE" | grep "^RESULT" >&3 || true
else
    step "Summary"
    python3 scripts/db_status.py --compare "$BEFORE"
    echo
    echo "CyberTrap pipeline completed."
fi
