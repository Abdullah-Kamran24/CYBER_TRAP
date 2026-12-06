#!/usr/bin/env bash
# Module 1: run several controlled lab attackers at once.
#
# Every attacker is its own short-lived client container on the internal
# cybertrap_lab network, so Docker gives each one its own source IP. Each has
# a lab attacker ID (RUN_...-A, -B, ...), a profile from
# honeypot/client/attacker_profiles.json and its own SSH banner or
# User-Agent. Attackers start one second apart.
#
# Usage:
#   ./scripts/simulate_attackers.sh                         all 6 profiles, one attacker each
#   ./scripts/simulate_attackers.sh --count 4               first 4 profiles of the default order
#   ./scripts/simulate_attackers.sh --profile normal        one attacker with one profile
#   ./scripts/simulate_attackers.sh --profile bruteforce --count 2
#   ./scripts/simulate_attackers.sh --profile reconnaissance | file_discovery | http | honeytoken | all
#   ./scripts/simulate_attackers.sh --analyse               then export logs, run the pipeline
#                                                           and print the source-IP verification report
# Options:
#   --run-name TEXT      label shown in the dashboard (default: "Lab run <time>")
#   --engine openssh     use the OpenSSH client + sshpass instead of paramiko
#   --sequential         one attacker after another (source IPs may then repeat)
#   --list               show the profiles and exit
#
# Safety: targets are only the CyberTrap honeypots on the internal network;
# brute force is bounded (max 10 attempts, at least 0.5 s apart); the lab
# isolation check runs first and nothing starts if it fails.
set -euo pipefail
source "$(dirname "$0")/common.sh"
cd "$PROJECT_ROOT"
PY="$(python_bin)"
PROFILES_FILE="honeypot/client/attacker_profiles.json"
MAX_ATTACKERS=12

PROFILE="all"; COUNT=""; RUN_NAME=""; ENGINE="paramiko"; SEQUENTIAL=0; ANALYSE=0
while [ $# -gt 0 ]; do
    case "$1" in
        --profile) PROFILE="${2:-}"; shift 2 ;;
        --count) COUNT="${2:-}"; shift 2 ;;
        --run-name) RUN_NAME="${2:-}"; shift 2 ;;
        --engine) ENGINE="${2:-}"; shift 2 ;;
        --sequential) SEQUENTIAL=1; shift ;;
        --analyse|--analyze) ANALYSE=1; shift ;;
        --list) "$PY" honeypot/client/simulate_attack.py --list-profiles; exit 0 ;;
        -h|--help) sed -n '2,29p' "$0"; exit 0 ;;
        *) fail "Unknown option: $1 (see --help)" ;;
    esac
done

case "$ENGINE" in paramiko|openssh) ;; *) fail "--engine must be paramiko or openssh" ;; esac

# Profile list from the JSON file (validated by the simulator's own loader).
mapfile -t ORDER < <(PROFILE_FILE="$PROFILES_FILE" "$PY" - <<'EOF'
import os, sys
sys.path.insert(0, "honeypot/client")
from simulate_attack import load_profiles
profiles, order, _ = load_profiles(os.environ["PROFILE_FILE"])
print("\n".join(order))
EOF
)
[ "${#ORDER[@]}" -gt 0 ] || fail "No profiles found in $PROFILES_FILE"

if [ "$PROFILE" = "all" ]; then
    COUNT="${COUNT:-${#ORDER[@]}}"
else
    printf '%s\n' "${ORDER[@]}" | grep -qx -- "$PROFILE" || fail "Unknown profile '$PROFILE'. Available: ${ORDER[*]} all"
    COUNT="${COUNT:-1}"
fi
[[ "$COUNT" =~ ^[0-9]+$ ]] && [ "$COUNT" -ge 1 ] && [ "$COUNT" -le "$MAX_ATTACKERS" ] \
    || fail "--count must be between 1 and $MAX_ATTACKERS"

PLAN=()
for ((i = 0; i < COUNT; i++)); do
    if [ "$PROFILE" = "all" ]; then PLAN+=("${ORDER[$((i % ${#ORDER[@]}))]}"); else PLAN+=("$PROFILE"); fi
done

# Never generate traffic unless the lab is isolated.
require_isolation "$COWRIE_CONTAINER" "$HTTP_CONTAINER"
container_running "$COWRIE_CONTAINER" || fail "$COWRIE_CONTAINER is not running. Run ./scripts/lab_setup.sh"
if printf '%s\n' "${PLAN[@]}" | grep -qE '^(http|honeytoken)$'; then
    container_running "$HTTP_CONTAINER" || fail "$HTTP_CONTAINER is not running. Run ./scripts/lab_setup.sh"
fi

info "Building client image $CLIENT_IMAGE (cached layers make this quick)"
$DOCKER build -f honeypot/dockerfile.client -t "$CLIENT_IMAGE" honeypot >/dev/null

RUN_ID="RUN_$(date -u +%Y%m%dT%H%M%SZ)_$(printf '%04x' $((RANDOM % 65536)))"
RUN_NAME="${RUN_NAME:-Lab run $(date -u '+%Y-%m-%d %H:%M UTC')}"
TMP="$(mktemp -d)"
NAMES=()
cleanup() { rm -rf "$TMP"; }
interrupted() {
    warn "Interrupted: stopping this run's attacker containers"
    for name in "${NAMES[@]}"; do $DOCKER rm -f "$name" >/dev/null 2>&1 || true; done
    "$PY" scripts/lab_manifest_tool.py run-end --run-id "$RUN_ID" --status failed >/dev/null || true
    exit 130
}
trap cleanup EXIT
trap interrupted INT TERM

"$PY" scripts/lab_manifest_tool.py run-start --run-id "$RUN_ID" --name "$RUN_NAME" \
    --scenario "$PROFILE" --description "$COUNT attacker(s): ${PLAN[*]}"
info "Run $RUN_ID: $COUNT attacker(s): ${PLAN[*]}"

LETTERS=(A B C D E F G H I J K L)
EXPECT=()
PIDS=()
for ((i = 0; i < COUNT; i++)); do
    letter="${LETTERS[$i]}"
    profile="${PLAN[$i]}"
    attacker_id="$RUN_ID-$letter"
    name="cybertrap_attacker_$(echo "$RUN_ID" | tr 'A-Z' 'a-z')_$(echo "$letter" | tr 'A-Z' 'a-z')"
    NAMES+=("$name")
    EXPECT+=(--expect "$attacker_id|Attacker $letter|$profile|$TMP/$letter.log")
    info "Starting Attacker $letter ($profile) as $name"
    $DOCKER run --rm --name "$name" --network "$LAB_NETWORK" \
        --label "cybertrap.run=$RUN_ID" --label "cybertrap.attacker=$attacker_id" \
        -e SSH_HOST="$COWRIE_CONTAINER" \
        -e HTTP_URL="http://$HTTP_CONTAINER:8080" \
        "$CLIENT_IMAGE" --profile "$profile" --engine "$ENGINE" \
        --attacker-id "$attacker_id" --attacker-name "Attacker $letter" --run-id "$RUN_ID" \
        > "$TMP/$letter.log" 2>&1 &
    PIDS+=($!)
    if [ "$SEQUENTIAL" = 1 ]; then
        wait "${PIDS[-1]}" || true
    else
        sleep 1
    fi
done

FAILED=0
for pid in "${PIDS[@]}"; do wait "$pid" || FAILED=$((FAILED + 1)); done

for ((i = 0; i < COUNT; i++)); do
    letter="${LETTERS[$i]}"
    printf '\n----- Attacker %s (%s) -----\n' "$letter" "${PLAN[$i]}"
    grep -v '^CYBERTRAP_MANIFEST ' "$TMP/$letter.log" || true
done

"$PY" scripts/lab_manifest_tool.py collect --run-id "$RUN_ID" "${EXPECT[@]}" || true
if [ "$FAILED" -eq "$COUNT" ]; then
    "$PY" scripts/lab_manifest_tool.py run-end --run-id "$RUN_ID" --status failed
    fail "Every attacker failed. Check the output above."
fi
"$PY" scripts/lab_manifest_tool.py run-end --run-id "$RUN_ID" --status completed
[ "$FAILED" -eq 0 ] || warn "$FAILED attacker(s) reported an error (see above)."
ok "Run $RUN_ID finished. Manifest: logs/lab_manifest.jsonl"

if [ "$ANALYSE" = 1 ]; then
    info "Waiting for the honeypots to flush their logs"
    sleep 5
    ./scripts/export_logs.sh
    ./run_pipeline.sh
    "$PY" scripts/verify_lab_run.py --run "$RUN_ID"
else
    info "Next: ./scripts/export_logs.sh && ./run_pipeline.sh && $PY scripts/verify_lab_run.py --run $RUN_ID"
    info "(or keep ./scripts/live_pipeline.sh running to see the attackers live in the dashboard)"
fi
