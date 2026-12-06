#!/usr/bin/env bash
# Module 2: controlled LAN ingress so ONE approved second laptop on the same
# Wi-Fi/router can reach the honeypots.
#
#   Laptop 2 --LAN--> <LAN_IP>:2222 / :8080 (published ONLY on Laptop 1's LAN IP)
#                     cybertrap_ingress gateway (allowlist: the approved laptop only)
#                     --internal network cybertrap_lab--> Cowrie / HTTP decoy
#
# The honeypots stay on the INTERNAL network (Internal=true is never changed);
# they get no route to the LAN or the internet. Only the gateway is reachable,
# only from the approved client IP, and it logs every connection so CyberTrap
# records the laptop's real source IP (backend/collectors/ingress.py).
# Two independent allowlists: host firewall (iptables DOCKER-USER chain) and the
# gateway itself.
#
# Two modes (only one at a time; both use the same gateway and keep the
# honeypots on the internal lab network):
#   LAN mode     one approved client on the same Wi-Fi (allowlist + firewall)
#   PUBLIC mode  anyone on the internet may reach TCP 8080 and 2222 (no VPN or
#                account needed), rate-limited by the gateway. Requires router
#                port forwarding done by YOU; never enabled automatically.
#
# Usage:
#   ./scripts/remote_access.sh enable --lan-ip 192.168.1.10 --client 192.168.1.20   LAN mode
#   ./scripts/remote_access.sh enable-public [--lan-ip 192.168.1.10] [--yes]        PUBLIC mode
#   ./scripts/remote_access.sh status
#   ./scripts/remote_access.sh public-ip       read-only public IP / CGNAT diagnostics
#   ./scripts/remote_access.sh disable-public  turn public mode off (LAN mode is left alone)
#   ./scripts/remote_access.sh disable         either mode: exports logs, removes the gateway and its firewall rules
#
# Options for enable:
#   --no-firewall   skip the iptables rules (the gateway allowlist still applies)
# Options for enable-public:
#   --lan-ip IP     LAN address the router forwards to (default: the default-route address)
#   --yes           skip the typed confirmation (you still own the decision)
set -euo pipefail
source "$(dirname "$0")/common.sh"
cd "$PROJECT_ROOT"
PY="$(python_bin)"

IPTABLES="${IPTABLES:-sudo iptables}"
RULE_TAG="cybertrap-ingress"
PORTS=(2222 8080)

usage() { sed -n '2,37p' "$0"; exit "${1:-0}"; }

# RFC 1918 LAN ranges, plus 100.64.0.0/10 for a private VPN such as Tailscale.
is_private_ipv4() {
    "$PY" -c 'import ipaddress,sys
a=ipaddress.ip_address(sys.argv[1])
ok=a.version==4 and any(a in ipaddress.ip_network(n) for n in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","100.64.0.0/10"))
sys.exit(0 if ok else 1)' "$1" 2>/dev/null
}

local_ipv4s() {
    if [ -n "${CYBERTRAP_LOCAL_IPS:-}" ]; then echo "$CYBERTRAP_LOCAL_IPS" | tr ' ,' '\n\n'; return; fi
    ip -o -4 addr show 2>/dev/null | awk '{split($4, a, "/"); print a[1]}'
}

default_route_ip() {
    local iface
    iface="$(ip route show default 2>/dev/null | awk '/^default/ {for (i=1;i<=NF;i++) if ($i=="dev") {print $(i+1); exit}}')"
    [ -n "$iface" ] && ip -o -4 addr show dev "$iface" 2>/dev/null | awk '{split($4,a,"/"); print a[1]; exit}'
}

# Prints administrator services (5000/5173/4173) listening on a non-loopback address.
admin_services_exposed() {
    command -v ss >/dev/null 2>&1 || return 1
    ss -ltnH 2>/dev/null | awk '{print $4}' | grep -E ':(5000|5173|4173)$' | grep -vE '^(127\.|\[::1\]:)'
}

lan_interface() {
    if [ -n "${CYBERTRAP_LAN_IFACE:-}" ]; then echo "$CYBERTRAP_LAN_IFACE"; return; fi
    ip -o -4 addr show 2>/dev/null | awk -v ip="$1" '{split($4, a, "/"); if (a[1] == ip) print $2}' | head -n1
}

config_value() { [ -f "$REMOTE_CONFIG" ] && sed -n "s/^$1=//p" "$REMOTE_CONFIG" | head -n1; }

firewall_rules() { $IPTABLES -S DOCKER-USER 2>/dev/null | grep -- "$RULE_TAG" || true; }

remove_firewall() {
    local rule
    while read -r rule; do
        [ -n "$rule" ] || continue
        # shellcheck disable=SC2086
        $IPTABLES ${rule/-A DOCKER-USER/-D DOCKER-USER} || warn "Could not remove firewall rule: $rule"
    done < <(firewall_rules)
}

add_firewall() {
    local lan_ip="$1" client="$2" iface port
    iface="$(lan_interface "$lan_ip")"
    [ -n "$iface" ] || { warn "No interface has $lan_ip; firewall rules skipped"; return 1; }
    remove_firewall
    for port in "${PORTS[@]}"; do
        # Docker-published ports bypass ufw, so the rules go into DOCKER-USER.
        $IPTABLES -I DOCKER-USER -i "$iface" -p tcp -m conntrack --ctorigdst "$lan_ip" \
            --ctorigdstport "$port" --ctdir ORIGINAL ! -s "$client" \
            -m comment --comment "$RULE_TAG" -j DROP
    done
    ok "Firewall: only $client may reach $lan_ip:2222 and $lan_ip:8080 (interface $iface)"
}

ensure_ingress_network() {
    if network_exists "$INGRESS_NETWORK"; then
        [ "$(network_internal "$INGRESS_NETWORK")" != "true" ] || fail "$INGRESS_NETWORK is internal; ports cannot be published on it."
    else
        info "Creating ingress network $INGRESS_NETWORK (no outbound NAT, no container-to-container traffic)"
        $DOCKER network create --driver bridge \
            -o com.docker.network.bridge.enable_ip_masquerade=false \
            -o com.docker.network.bridge.enable_icc=false \
            "$INGRESS_NETWORK" >/dev/null
    fi
}

status() {
    local problems
    info "Remote access status"
    if container_exists "$INGRESS_CONTAINER"; then
        if container_running "$INGRESS_CONTAINER"; then ok "$INGRESS_CONTAINER running"; else warn "$INGRESS_CONTAINER exists but is stopped"; fi
        info "Published: $($DOCKER inspect -f '{{range $port, $conf := .HostConfig.PortBindings}}{{range $conf}}{{.HostIp}}:{{.HostPort}}->{{$port}} {{end}}{{end}}' "$INGRESS_CONTAINER" 2>/dev/null)"
    else
        info "$INGRESS_CONTAINER not present: remote access is DISABLED (honeypots reachable only inside the lab)"
    fi
    if [ -f "$REMOTE_CONFIG" ]; then
        if [ "$(config_value MODE)" = "public" ]; then
            warn "Mode: PUBLIC (any internet client, rate limited) on $(config_value LAN_IP):2222/8080 since $(config_value ENABLED_AT)"
            info "Internet clients reach it only if the router forwards TCP 8080/2222 to $(config_value LAN_IP) and there is no CGNAT (./scripts/remote_access.sh public-ip)."
        else
            info "Mode: LAN | approved LAN IP: $(config_value LAN_IP) | approved client: $(config_value CLIENT_IP) | since $(config_value ENABLED_AT)"
        fi
    fi
    if [ -n "$(firewall_rules)" ]; then ok "Firewall rules present:"; firewall_rules | sed 's/^/    /'; else info "No CyberTrap firewall rules in DOCKER-USER"; fi
    problems="$(ingress_problems)"
    if [ -n "$problems" ]; then printf '\033[1;31m[SECURITY]\033[0m %s\n' "$problems"; return 1; fi
    return 0
}

enable() {
    local lan_ip="" client="" firewall=1
    while [ $# -gt 0 ]; do
        case "$1" in
            --lan-ip) lan_ip="${2:-}"; shift 2 ;;
            --client) client="${2:-}"; shift 2 ;;
            --no-firewall) firewall=0; shift ;;
            *) fail "Unknown option for enable: $1" ;;
        esac
    done
    [ -n "$lan_ip" ] && [ -n "$client" ] || fail "enable needs --lan-ip <Laptop 1 LAN IP> and --client <Laptop 2 IP>"
    is_private_ipv4 "$lan_ip" || fail "--lan-ip $lan_ip is not a private LAN IPv4 address. CyberTrap never publishes honeypots on public, loopback or wildcard (0.0.0.0) addresses."
    is_private_ipv4 "$client" || fail "--client $client must be the private LAN IPv4 address of the demo laptop."
    [ "$lan_ip" != "$client" ] || fail "--client must be the second laptop, not this machine."
    local_ipv4s | grep -qx -- "$lan_ip" || fail "$lan_ip is not assigned to this machine. Check: ip -4 addr"

    require_isolation "$COWRIE_CONTAINER" "$HTTP_CONTAINER"
    container_running "$COWRIE_CONTAINER" || fail "$COWRIE_CONTAINER is not running. Run ./scripts/lab_setup.sh"
    container_running "$HTTP_CONTAINER" || fail "$HTTP_CONTAINER is not running. Run ./scripts/lab_setup.sh"

    if container_exists "$INGRESS_CONTAINER" && [ "$(config_value MODE)" = "public" ]; then
        fail "Public mode is enabled. Run ./scripts/remote_access.sh disable-public first, then enable LAN mode."
    fi
    if container_exists "$INGRESS_CONTAINER"; then
        if [ "$(config_value LAN_IP)" = "$lan_ip" ] && [ "$(config_value CLIENT_IP)" = "$client" ]; then
            container_running "$INGRESS_CONTAINER" || $DOCKER start "$INGRESS_CONTAINER" >/dev/null
            ok "Remote access already enabled for $client on $lan_ip"
            status
            return
        fi
        fail "$INGRESS_CONTAINER already exists with another configuration. Run ./scripts/remote_access.sh disable first."
    fi

    ensure_ingress_network

    info "Building ingress gateway image $INGRESS_IMAGE"
    $DOCKER build -t "$INGRESS_IMAGE" honeypot/ingress >/dev/null

    info "Creating $INGRESS_CONTAINER: $lan_ip:2222 and $lan_ip:8080, allowed client $client"
    $DOCKER create --name "$INGRESS_CONTAINER" \
        --network "$INGRESS_NETWORK" \
        -p "$lan_ip:2222:2222" -p "$lan_ip:8080:8080" \
        -e ACCESS_MODE=lan -e ALLOWED_CLIENTS="$client" \
        -e SSH_UPSTREAM="$COWRIE_CONTAINER:2222" -e HTTP_UPSTREAM="$HTTP_CONTAINER:8080" \
        -v "$INGRESS_LOG_VOLUME:/var/log/cybertrap" \
        --read-only --cap-drop ALL --security-opt no-new-privileges \
        --memory 128m --pids-limit 64 \
        --restart unless-stopped \
        "$INGRESS_IMAGE" >/dev/null
    $DOCKER network connect "$LAB_NETWORK" "$INGRESS_CONTAINER"

    mkdir -p "$(dirname "$REMOTE_CONFIG")"
    local run_id="RUN_$(date -u +%Y%m%dT%H%M%SZ)_REMOTE"
    umask 077
    printf 'MODE=lan\nLAN_IP=%s\nCLIENT_IP=%s\nRUN_ID=%s\nENABLED_AT=%s\n' "$lan_ip" "$client" "$run_id" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$REMOTE_CONFIG"

    # Re-check the full design (including the new gateway) before starting it.
    if ! problems="$(ingress_problems)" || [ -n "$problems" ]; then
        printf '\033[1;31m[SECURITY]\033[0m %s\n' "$problems" >&2
        $DOCKER rm -f "$INGRESS_CONTAINER" >/dev/null 2>&1 || true
        rm -f "$REMOTE_CONFIG"
        fail "Ingress gateway did not match the approved design; it was removed again."
    fi
    $DOCKER start "$INGRESS_CONTAINER" >/dev/null

    if [ "$firewall" = 1 ]; then
        add_firewall "$lan_ip" "$client" || warn "Firewall rules not added; the gateway allowlist still blocks other clients."
    else
        warn "--no-firewall: relying on the gateway allowlist only."
    fi

    "$PY" scripts/lab_manifest_tool.py remote-start --run-id "$run_id" --client-ip "$client" >/dev/null
    ok "Remote access ENABLED for $client"
    cat <<EOF

On Laptop 2 ($client), Ubuntu terminal:
    ssh -p 2222 root@$lan_ip            # wrong password fails (logged); demo password Corvane@2026 opens the fake terminal
                                        # then: whoami; pwd; ls; cat admin_passwords.txt; cat config.txt; exit
    Browser: http://$lan_ip:8080/       # fake company portal; demo account j.harper@corvane.lab / Harbor#2026
    curl -H "X-API-Key: <key from config.txt>" http://$lan_ip:8080/api/v1/integrations/status   # honeytoken HT-001
  Optional check script:  bash remote_client_check.sh $lan_ip   (copy scripts/remote_client_check.sh to Laptop 2)

On Laptop 1: keep ./scripts/live_pipeline.sh running, then verify with ./scripts/check_remote_access.sh
Disable after the demonstration: ./scripts/remote_access.sh disable
EOF
}

enable_public() {
    local lan_ip="" assume_yes=0 answer exposed problems
    while [ $# -gt 0 ]; do
        case "$1" in
            --lan-ip) lan_ip="${2:-}"; shift 2 ;;
            --yes) assume_yes=1; shift ;;
            *) fail "Unknown option for enable-public: $1" ;;
        esac
    done
    [ -n "$lan_ip" ] || lan_ip="$(default_route_ip || true)"
    [ -n "$lan_ip" ] || fail "Could not detect the LAN IP. Pass it: --lan-ip <Laptop 1 LAN IP> (see: ip -4 addr)"
    # Published on the LAN address only; the ROUTER forwards public TCP 8080/2222
    # to it. Never 0.0.0.0, never a Docker bridge address.
    is_private_ipv4 "$lan_ip" || fail "--lan-ip $lan_ip must be this laptop's private LAN address (the router forwards to it)."
    local_ipv4s | grep -qx -- "$lan_ip" || fail "$lan_ip is not assigned to this machine. Check: ip -4 addr"

    if exposed="$(admin_services_exposed)" && [ -n "$exposed" ]; then
        fail "Administrator service listening on a network address ($exposed). Restart the dashboard/backend on 127.0.0.1 first."
    fi

    require_isolation "$COWRIE_CONTAINER" "$HTTP_CONTAINER"
    container_running "$COWRIE_CONTAINER" || fail "$COWRIE_CONTAINER is not running. Run ./scripts/lab_setup.sh"
    container_running "$HTTP_CONTAINER" || fail "$HTTP_CONTAINER is not running. Run ./scripts/lab_setup.sh"

    if container_exists "$INGRESS_CONTAINER"; then
        if [ "$(config_value MODE)" = "public" ] && [ "$(config_value LAN_IP)" = "$lan_ip" ]; then
            container_running "$INGRESS_CONTAINER" || $DOCKER start "$INGRESS_CONTAINER" >/dev/null
            ok "Public mode already enabled on $lan_ip"
            status
            return
        fi
        fail "$INGRESS_CONTAINER already exists (mode: $(config_value MODE || true)). Run ./scripts/remote_access.sh disable first."
    fi

    echo
    echo "  PUBLIC MODE makes the HONEYPOTS (only) reachable by anyone on the internet:"
    echo "      TCP 8080 (fake Corvane portal) and TCP 2222 (Cowrie fake SSH), published on $lan_ip."
    echo "  They stay on the internal Docker network. Dashboard (5173), backend (5000),"
    echo "  real SSH (22) and the database stay private."
    echo "  Gateway limits per client: ${PUBLIC_MAX_CONN_PER_CLIENT:-10} concurrent, ${PUBLIC_MAX_NEW_PER_MINUTE:-30} new/minute; total ${PUBLIC_MAX_TOTAL_CONN:-200}."
    echo "  Internet access also needs YOUR router to forward TCP 8080 and 2222 to $lan_ip."
    echo
    if [ "$assume_yes" != 1 ]; then
        read -r -p "Type PUBLIC to enable public mode: " answer || answer=""
        [ "$answer" = "PUBLIC" ] || fail "Not confirmed. Nothing was changed."
    fi

    ensure_ingress_network
    info "Building ingress gateway image $INGRESS_IMAGE"
    $DOCKER build -t "$INGRESS_IMAGE" honeypot/ingress >/dev/null

    info "Creating $INGRESS_CONTAINER in PUBLIC mode: $lan_ip:2222 and $lan_ip:8080"
    $DOCKER create --name "$INGRESS_CONTAINER" \
        --network "$INGRESS_NETWORK" \
        -p "$lan_ip:2222:2222" -p "$lan_ip:8080:8080" \
        -e ACCESS_MODE=public \
        -e MAX_CONN_PER_CLIENT="${PUBLIC_MAX_CONN_PER_CLIENT:-10}" \
        -e MAX_NEW_PER_MINUTE="${PUBLIC_MAX_NEW_PER_MINUTE:-30}" \
        -e MAX_TOTAL_CONN="${PUBLIC_MAX_TOTAL_CONN:-200}" \
        -e IDLE_TIMEOUT="${PUBLIC_IDLE_TIMEOUT:-600}" \
        -e SSH_UPSTREAM="$COWRIE_CONTAINER:2222" -e HTTP_UPSTREAM="$HTTP_CONTAINER:8080" \
        -v "$INGRESS_LOG_VOLUME:/var/log/cybertrap" \
        --read-only --cap-drop ALL --security-opt no-new-privileges \
        --memory 128m --pids-limit 64 \
        --restart unless-stopped \
        "$INGRESS_IMAGE" >/dev/null
    $DOCKER network connect "$LAB_NETWORK" "$INGRESS_CONTAINER"

    mkdir -p "$(dirname "$REMOTE_CONFIG")"
    local run_id="RUN_$(date -u +%Y%m%dT%H%M%SZ)_PUBLIC"
    umask 077
    printf 'MODE=public\nLAN_IP=%s\nCLIENT_IP=\nRUN_ID=%s\nENABLED_AT=%s\n' "$lan_ip" "$run_id" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$REMOTE_CONFIG"

    if ! problems="$(ingress_problems)" || [ -n "$problems" ]; then
        printf '\033[1;31m[SECURITY]\033[0m %s\n' "$problems" >&2
        $DOCKER rm -f "$INGRESS_CONTAINER" >/dev/null 2>&1 || true
        rm -f "$REMOTE_CONFIG"
        fail "Ingress gateway did not match the approved design; it was removed again."
    fi
    # LAN allowlist rules would block internet clients; public mode relies on the gateway limits.
    if [ -n "$(firewall_rules)" ]; then remove_firewall || warn "Could not remove the LAN firewall rules"; fi
    $DOCKER start "$INGRESS_CONTAINER" >/dev/null

    ok "PUBLIC mode ENABLED on $lan_ip (honeypot ports 8080 and 2222 only)"
    echo
    echo "Next steps (Laptop 1):"
    echo "  1. ./scripts/remote_access.sh public-ip     shows the public IP and checks for CGNAT"
    echo "  2. Router (manual): forward TCP 8080 -> $lan_ip:8080 and TCP 2222 -> $lan_ip:2222"
    echo "     NEVER forward 5173, 5000, 22 or any database/Docker port."
    echo "  3. Test from a genuinely external network (phone on mobile data, Wi-Fi OFF):"
    echo "        http://<PUBLIC_IP>:8080        ssh -p 2222 root@<PUBLIC_IP>"
    echo "     A test from the same Wi-Fi does NOT prove public access."
    echo "  4. Keep ./scripts/live_pipeline.sh running; events appear on the dashboard."
    echo "Turn it off:  ./scripts/remote_access.sh disable-public"
}

disable_public() {
    if [ ! -f "$REMOTE_CONFIG" ] || [ "$(config_value MODE)" != "public" ]; then
        info "Public mode is not enabled. Nothing changed."
        info "LAN mode (if enabled) is turned off with: ./scripts/remote_access.sh disable"
        return 0
    fi
    disable
    info "Remember to remove the 8080/2222 port forwarding rules from your router."
}

disable() {
    local run_id
    run_id="$(config_value RUN_ID || true)"
    if container_exists "$INGRESS_CONTAINER"; then
        info "Exporting logs before removing the gateway"
        ./scripts/export_logs.sh || warn "Log export failed; continuing"
        $DOCKER rm -f "$INGRESS_CONTAINER" >/dev/null
        ok "Removed $INGRESS_CONTAINER (the honeypots and the lab network are unchanged)"
    else
        info "$INGRESS_CONTAINER not present"
    fi
    if [ -n "$(firewall_rules)" ]; then remove_firewall && ok "CyberTrap firewall rules removed"; fi
    if [ -n "$run_id" ]; then "$PY" scripts/lab_manifest_tool.py remote-end --run-id "$run_id" >/dev/null || true; fi
    rm -f "$REMOTE_CONFIG"
    ok "Remote access DISABLED. Network $INGRESS_NETWORK is kept (unused); remove it with: $DOCKER network rm $INGRESS_NETWORK"
}

case "${1:-}" in
    enable) shift; enable "$@" ;;
    enable-public) shift; enable_public "$@" ;;
    disable-public) disable_public ;;
    public-ip) shift; exec bash "$PROJECT_ROOT/scripts/public_ip_check.sh" "$@" ;;
    disable) disable ;;
    status) status ;;
    -h|--help|"") usage 0 ;;
    *) usage 1 ;;
esac
