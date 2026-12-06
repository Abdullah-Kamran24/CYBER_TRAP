#!/usr/bin/env bash
# Phase 1: create or verify the isolated CyberTrap laboratory.
#
# Creates only what is missing; existing containers are left untouched.
#   * Docker network  cybertrap_lab   (internal: no route to the internet)
#   * Cowrie SSH honeypot  cybertrap_cowrie  (port 2222 inside the network;
#                          demo credentials and SSH decoy files are applied by
#                          scripts/cowrie_configure.sh when it is created)
#   * HTTP decoy           cybertrap_http    (port 8080 inside the network)
#   * Test client image    cybertrap_client
#
# Usage:
#   ./scripts/lab_setup.sh                 create missing parts, then show status
#   ./scripts/lab_setup.sh --recreate-http rebuild the HTTP decoy image and container
#                                          (exports its logs first)
#   ./scripts/lab_setup.sh --status        show status and isolation checks only
#                                          (exit code 1 if anything is not isolated)
#
# Security: setup stops with an error if the lab network exists but is not
# internal, or if a honeypot container is attached to a non-internal network
# or publishes ports on public interfaces. It never deletes or changes an
# existing network or container.
set -euo pipefail
source "$(dirname "$0")/common.sh"
cd "$PROJECT_ROOT"

MODE="${1:-}"

status() {
    local insecure=0 problems name
    info "Lab status"

    if network_exists "$LAB_NETWORK"; then
        if [ "$(network_internal "$LAB_NETWORK")" = "true" ]; then
            ok "Network $LAB_NETWORK exists and is INTERNAL (isolated: no route to the internet)"
        else
            printf '\033[1;31m[SECURITY]\033[0m Network %s exists but is NOT internal (Internal=%s)\n' \
                "$LAB_NETWORK" "$(network_internal "$LAB_NETWORK")"
            insecure=1
        fi
    else
        warn "Network $LAB_NETWORK missing (lab_setup.sh creates it as internal)"
    fi

    for name in "$COWRIE_CONTAINER" "$HTTP_CONTAINER"; do
        if container_running "$name"; then
            ok "$name running ($($DOCKER inspect -f '{{range $net, $conf := .NetworkSettings.Networks}}{{$net}}={{$conf.IPAddress}} {{end}}' "$name"))"
        elif container_exists "$name"; then
            warn "$name exists but is stopped. Start it: $DOCKER start $name"
        else
            warn "$name missing"
            continue
        fi
        problems="$(container_problems "$name")"
        if [ -n "$problems" ]; then
            printf '\033[1;31m[SECURITY]\033[0m %s\n' "$problems"
            insecure=1
        else
            ok "$name is isolated (internal networks only, no ports published on public interfaces)"
        fi
    done

    if $DOCKER image inspect "$CLIENT_IMAGE" >/dev/null 2>&1; then
        ok "Client image $CLIENT_IMAGE built"
    else
        warn "Client image $CLIENT_IMAGE missing"
    fi

    if container_exists "$INGRESS_CONTAINER"; then
        problems="$(ingress_problems)"
        if [ -n "$problems" ]; then
            printf '\033[1;31m[SECURITY]\033[0m %s\n' "$problems"
            insecure=1
        else
            ok "$INGRESS_CONTAINER (LAN ingress for the approved demo laptop) follows the approved design"
        fi
    else
        info "Remote access disabled (no $INGRESS_CONTAINER). Enable with ./scripts/remote_access.sh enable"
    fi
    write_lab_status_json 2>/dev/null || true

    if [ "$insecure" = 1 ]; then
        warn "Isolation problems found. Honeypots must only run on an internal network. Nothing was changed."
        return 1
    fi
    return 0
}

if [ "$MODE" = "--status" ]; then
    status
    exit $?
fi

command -v docker >/dev/null 2>&1 || fail "Docker is not installed. Install it with: sudo apt install docker.io"

# Network ---------------------------------------------------------------
if ! network_exists "$LAB_NETWORK"; then
    info "Creating internal network $LAB_NETWORK"
    $DOCKER network create --internal "$LAB_NETWORK" >/dev/null
fi

# Security gate: refuse to start or create anything on a non-isolated lab.
# Existing networks and containers are never deleted or modified here.
if [ "$(network_internal "$LAB_NETWORK")" != "true" ]; then
    fail "SECURITY: Docker network $LAB_NETWORK exists but is not internal. Honeypots must not run on it.
       Fix (after stopping containers that use it):
         $DOCKER network rm $LAB_NETWORK && ./scripts/lab_setup.sh
       or use a different internal network: LAB_NETWORK=cybertrap_lab_internal ./scripts/lab_setup.sh"
fi
require_isolation "$COWRIE_CONTAINER" "$HTTP_CONTAINER"

# Cowrie ----------------------------------------------------------------
if ! container_exists "$COWRIE_CONTAINER"; then
    info "Creating Cowrie container $COWRIE_CONTAINER ($COWRIE_IMAGE)"
    $DOCKER pull "$COWRIE_IMAGE"
    $DOCKER run -d --name "$COWRIE_CONTAINER" \
        --network "$LAB_NETWORK" \
        --restart unless-stopped \
        "$COWRIE_IMAGE" >/dev/null
    # Demo credentials and the SSH decoy files (see honeypot/cowrie/).
    bash "$PROJECT_ROOT/scripts/cowrie_configure.sh" --yes || warn "Cowrie configuration failed; run ./scripts/cowrie_configure.sh"
elif ! container_running "$COWRIE_CONTAINER"; then
    $DOCKER start "$COWRIE_CONTAINER" >/dev/null
fi

# HTTP decoy ------------------------------------------------------------
if [ "$MODE" = "--recreate-http" ] && container_exists "$HTTP_CONTAINER"; then
    info "Exporting HTTP logs before recreating $HTTP_CONTAINER"
    "$PROJECT_ROOT/scripts/export_logs.sh" || true
    $DOCKER rm -f "$HTTP_CONTAINER" >/dev/null
fi

if [ "$MODE" = "--recreate-http" ] || ! $DOCKER image inspect "$HTTP_IMAGE" >/dev/null 2>&1; then
    info "Building HTTP decoy image $HTTP_IMAGE"
    $DOCKER build -t "$HTTP_IMAGE" honeypot/http_decoy
fi

if ! container_exists "$HTTP_CONTAINER"; then
    info "Creating HTTP decoy container $HTTP_CONTAINER"
    $DOCKER run -d --name "$HTTP_CONTAINER" \
        --network "$LAB_NETWORK" \
        --restart unless-stopped \
        -v "$HTTP_LOG_VOLUME:/var/log/cybertrap" \
        "$HTTP_IMAGE" >/dev/null
elif ! container_running "$HTTP_CONTAINER"; then
    $DOCKER start "$HTTP_CONTAINER" >/dev/null
fi

# Client ----------------------------------------------------------------
info "Building test client image $CLIENT_IMAGE"
$DOCKER build -f honeypot/dockerfile.client -t "$CLIENT_IMAGE" honeypot >/dev/null

require_isolation "$COWRIE_CONTAINER" "$HTTP_CONTAINER"
status
ok "Lab ready and isolated. Generate activity: ./scripts/simulate_attack.sh all"
