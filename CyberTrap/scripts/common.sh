#!/usr/bin/env bash
# Shared settings for CyberTrap lab scripts. Override any value with an
# environment variable, for example: COWRIE_CONTAINER=mycowrie ./scripts/export_logs.sh

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

LAB_NETWORK="${LAB_NETWORK:-cybertrap_lab}"
COWRIE_CONTAINER="${COWRIE_CONTAINER:-cybertrap_cowrie}"
HTTP_CONTAINER="${HTTP_CONTAINER:-cybertrap_http}"
COWRIE_IMAGE="${COWRIE_IMAGE:-cowrie/cowrie:latest}"
HTTP_IMAGE="${HTTP_IMAGE:-cybertrap_http_image}"
CLIENT_IMAGE="${CLIENT_IMAGE:-cybertrap_client}"
HTTP_LOG_VOLUME="${HTTP_LOG_VOLUME:-cybertrap_http_logs}"

# Controlled LAN ingress for the second laptop (scripts/remote_access.sh).
INGRESS_CONTAINER="${INGRESS_CONTAINER:-cybertrap_ingress}"
INGRESS_NETWORK="${INGRESS_NETWORK:-cybertrap_ingress}"
INGRESS_IMAGE="${INGRESS_IMAGE:-cybertrap_ingress_image}"
INGRESS_LOG_VOLUME="${INGRESS_LOG_VOLUME:-cybertrap_ingress_logs}"
REMOTE_CONFIG="${REMOTE_CONFIG:-$PROJECT_ROOT/logs/remote_access.env}"

# Use plain docker when the user may access the daemon, otherwise sudo docker.
if [ -z "${DOCKER:-}" ]; then
    if docker info >/dev/null 2>&1; then
        DOCKER="docker"
    else
        DOCKER="sudo docker"
    fi
fi

info()  { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
ok()    { printf '\033[1;32m[OK]\033[0m %s\n' "$*"; }
warn()  { printf '\033[1;33m[WARN]\033[0m %s\n' "$*"; }
fail()  { printf '\033[1;31m[ERROR]\033[0m %s\n' "$*" >&2; exit 1; }

container_exists() { $DOCKER container inspect "$1" >/dev/null 2>&1; }

# ---------------------------------------------------------------- isolation
# The lab must run on an INTERNAL Docker network (no route to the internet).
# These checks never delete or modify networks or containers; they only
# refuse to continue and explain how to fix the problem.

network_exists() { $DOCKER network inspect "$1" >/dev/null 2>&1; }
network_internal() { $DOCKER network inspect -f '{{.Internal}}' "$1" 2>/dev/null; }

# Prints problems (one per line) for the lab network; prints nothing if isolated.
lab_network_problems() {
    if ! network_exists "$LAB_NETWORK"; then
        echo "Network $LAB_NETWORK does not exist."
        return
    fi
    local internal
    internal="$(network_internal "$LAB_NETWORK")"
    if [ "$internal" != "true" ]; then
        echo "Network $LAB_NETWORK is NOT internal (Internal=$internal): containers on it can reach the internet."
    fi
}

# Prints isolation problems for one container; prints nothing if it is isolated.
container_problems() {
    local name="$1" networks network internal bindings binding host
    networks="$($DOCKER inspect -f '{{range $name, $net := .NetworkSettings.Networks}}{{$name}} {{end}}' "$name" 2>/dev/null)"
    case " $networks " in
        *" $LAB_NETWORK "*) ;;
        *) echo "$name is not attached to $LAB_NETWORK (attached to: ${networks:-none})." ;;
    esac
    for network in $networks; do
        internal="$(network_internal "$network")"
        if [ "$internal" != "true" ]; then
            echo "$name is attached to non-internal network '$network'. Fix: $DOCKER network disconnect $network $name"
        fi
    done
    bindings="$($DOCKER inspect -f '{{range $port, $conf := .HostConfig.PortBindings}}{{range $conf}}{{.HostIp}}|{{.HostPort}}|{{$port}} {{end}}{{end}}' "$name" 2>/dev/null)"
    for binding in $bindings; do
        host="${binding%%|*}"
        case "$host" in
            127.*|::1) ;;  # loopback-only publishing is not reachable from other machines
            *) echo "$name publishes ${binding##*|} on all host interfaces (${host:-0.0.0.0}:$(echo "$binding" | cut -d'|' -f2)). Recreate it without -p." ;;
        esac
    done
}

# Prints problems for the ingress gateway; prints nothing if it follows the
# approved design (lab network + its own ingress network only, ports 2222/8080
# published on the configured LAN IP only).
ingress_problems() {
    container_exists "$INGRESS_CONTAINER" || return 0
    local networks network bindings binding host port lan_ip=""
    [ -f "$REMOTE_CONFIG" ] && lan_ip="$(sed -n 's/^LAN_IP=//p' "$REMOTE_CONFIG" | head -n1)"
    networks="$($DOCKER inspect -f '{{range $name, $net := .NetworkSettings.Networks}}{{$name}} {{end}}' "$INGRESS_CONTAINER" 2>/dev/null)"
    for network in $networks; do
        case "$network" in
            "$LAB_NETWORK"|"$INGRESS_NETWORK") ;;
            *) echo "$INGRESS_CONTAINER is attached to unexpected network '$network'. Fix: $DOCKER network disconnect $network $INGRESS_CONTAINER" ;;
        esac
    done
    bindings="$($DOCKER inspect -f '{{range $port, $conf := .HostConfig.PortBindings}}{{range $conf}}{{.HostIp}}|{{.HostPort}}|{{$port}} {{end}}{{end}}' "$INGRESS_CONTAINER" 2>/dev/null)"
    for binding in $bindings; do
        host="${binding%%|*}"
        port="$(echo "$binding" | cut -d'|' -f2)"
        if [ -z "$lan_ip" ] || [ "$host" != "$lan_ip" ]; then
            echo "$INGRESS_CONTAINER publishes port $port on '${host:-0.0.0.0}', not on the approved LAN IP '${lan_ip:-unset}'. Run: ./scripts/remote_access.sh disable"
        fi
        case "$port" in 2222|8080) ;; *) echo "$INGRESS_CONTAINER publishes unexpected port $port. Run: ./scripts/remote_access.sh disable" ;; esac
    done
}

# Stops the calling script unless the lab network and the given containers are isolated.
require_isolation() {
    local problems name
    problems="$(lab_network_problems)"
    for name in "$@"; do
        container_exists "$name" && problems="$problems"$'\n'"$(container_problems "$name")"
    done
    problems="$problems"$'\n'"$(ingress_problems)"
    problems="$(printf '%s\n' "$problems" | sed '/^$/d')"
    if [ -n "$problems" ]; then
        printf '\033[1;31m[SECURITY]\033[0m %s\n' "$problems" >&2
        fail "Lab isolation check failed. Nothing was started. Fix the problems above (no network or container was changed)."
    fi
}
# Writes logs/lab_status.json for the dashboard's Lab Management page. The
# Flask API only READS this file; it never runs Docker commands itself.
write_lab_status_json() {
    local dir="${CYBERTRAP_LOG_DIR:-$PROJECT_ROOT/logs}" name running ip nets problems isolated=true
    local out="$dir/lab_status.json"
    mkdir -p "$dir"
    [ -z "$(lab_network_problems)" ] || isolated=false
    {
        printf '{"checked_at":"%s","network":{"name":"%s","exists":%s,"internal":%s},"containers":[' \
            "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$LAB_NETWORK" \
            "$(network_exists "$LAB_NETWORK" && echo true || echo false)" \
            "$([ "$(network_internal "$LAB_NETWORK")" = "true" ] && echo true || echo false)"
        local first=1
        for name in "$COWRIE_CONTAINER" "$HTTP_CONTAINER" "$INGRESS_CONTAINER"; do
            container_exists "$name" || { [ "$name" = "$INGRESS_CONTAINER" ] && continue; }
            running=false; container_running "$name" && running=true
            ip="$($DOCKER inspect -f "{{with index .NetworkSettings.Networks \"$LAB_NETWORK\"}}{{.IPAddress}}{{end}}" "$name" 2>/dev/null | tr -cd '0-9a-f:.')"
            nets="$($DOCKER inspect -f '{{range $n, $c := .NetworkSettings.Networks}}{{$n}} {{end}}' "$name" 2>/dev/null | tr -cd 'A-Za-z0-9_. -')"
            if [ "$name" = "$INGRESS_CONTAINER" ]; then problems="$(ingress_problems)"; else problems="$(container_problems "$name" 2>/dev/null)"; fi
            [ -z "$problems" ] || isolated=false
            [ "$first" = 1 ] || printf ','
            first=0
            printf '{"name":"%s","exists":%s,"running":%s,"lab_ip":"%s","networks":"%s","isolated":%s}' \
                "$name" "$(container_exists "$name" && echo true || echo false)" "$running" "$ip" "${nets% }" \
                "$([ -z "$problems" ] && echo true || echo false)"
        done
        printf '],"remote_access":%s,"isolated":%s}\n' \
            "$(container_exists "$INGRESS_CONTAINER" && echo true || echo false)" "$isolated"
    } > "$out.tmp" && mv "$out.tmp" "$out"
}

container_running() { [ "$($DOCKER container inspect -f '{{.State.Running}}' "$1" 2>/dev/null)" = "true" ]; }

python_bin() {
    if [ -x "$PROJECT_ROOT/venv/bin/python3" ]; then
        echo "$PROJECT_ROOT/venv/bin/python3"
    else
        echo "python3"
    fi
}
