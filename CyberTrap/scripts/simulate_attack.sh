#!/usr/bin/env bash
# Phase 1/7: generate controlled test activity from the isolated client container.
#
# Usage:
#   ./scripts/simulate_attack.sh all                 every scenario
#   ./scripts/simulate_attack.sh normal              one low-risk SSH session
#   ./scripts/simulate_attack.sh suspicious          one high-risk SSH session
#   ./scripts/simulate_attack.sh suspicious_variant  a similar second attack
#   ./scripts/simulate_attack.sh bruteforce          failed logins only
#   ./scripts/simulate_attack.sh http                HTTP decoy interaction
#   ./scripts/simulate_attack.sh all --engine openssh   use OpenSSH + sshpass instead of paramiko
set -euo pipefail
source "$(dirname "$0")/common.sh"
cd "$PROJECT_ROOT"

[ $# -ge 1 ] || set -- all

# Never generate traffic unless the lab is isolated.
require_isolation "$COWRIE_CONTAINER" "$HTTP_CONTAINER"

container_running "$COWRIE_CONTAINER" || fail "$COWRIE_CONTAINER is not running. Run ./scripts/lab_setup.sh"
container_running "$HTTP_CONTAINER" || warn "$HTTP_CONTAINER is not running; HTTP scenario will fail."

if ! $DOCKER image inspect "$CLIENT_IMAGE" >/dev/null 2>&1; then
    info "Building client image $CLIENT_IMAGE"
    $DOCKER build -f honeypot/dockerfile.client -t "$CLIENT_IMAGE" honeypot >/dev/null
fi

$DOCKER run --rm --network "$LAB_NETWORK" \
    -e SSH_HOST="$COWRIE_CONTAINER" \
    -e HTTP_URL="http://$HTTP_CONTAINER:8080" \
    "$CLIENT_IMAGE" "$@"
