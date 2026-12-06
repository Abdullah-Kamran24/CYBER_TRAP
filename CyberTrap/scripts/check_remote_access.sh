#!/usr/bin/env bash
# Module 2: verify the second-laptop setup on Laptop 1 (read-only checks).
#
# Checks: Docker containers, lab network isolation, ingress gateway design,
# host listening ports, firewall rules, Flask backend, Cowrie and HTTP decoy
# readiness (without creating honeypot sessions), and finally which events
# the approved laptop actually produced (source IP stored by CyberTrap).
#
# Usage: ./scripts/check_remote_access.sh
# Exit code: 0 all required checks passed, 1 otherwise.
set -uo pipefail
source "$(dirname "$0")/common.sh"
cd "$PROJECT_ROOT"
PY="$(python_bin)"
IPTABLES="${IPTABLES:-sudo -n iptables}"
FAILS=0

pass() { printf '  \033[1;32mPASS\033[0m %s\n' "$*"; }
miss() { printf '  \033[1;31mFAIL\033[0m %s\n' "$*"; FAILS=$((FAILS + 1)); }
note() { printf '  \033[1;33mNOTE\033[0m %s\n' "$*"; }

LAN_IP=""; CLIENT_IP=""; MODE=""
if [ -f "$REMOTE_CONFIG" ]; then
    MODE="$(sed -n 's/^MODE=//p' "$REMOTE_CONFIG" | head -n1)"
    MODE="${MODE:-lan}"
    LAN_IP="$(sed -n 's/^LAN_IP=//p' "$REMOTE_CONFIG" | head -n1)"
    CLIENT_IP="$(sed -n 's/^CLIENT_IP=//p' "$REMOTE_CONFIG" | head -n1)"
fi

# Port 2222 (08AE) / 8080 (1F90) in LISTEN state (0A) inside a container,
# read from /proc so no connection (and no honeypot session) is created.
listening_inside() {
    local name="$1" hex="$2"
    $DOCKER exec "$name" cat /proc/net/tcp /proc/net/tcp6 2>/dev/null | awk -v p=":$hex" '$2 ~ p"$" && $4 == "0A" {found=1} END {exit !found}'
}

echo "1. Docker containers"
for name in "$COWRIE_CONTAINER" "$HTTP_CONTAINER" "$INGRESS_CONTAINER"; do
    if container_running "$name"; then pass "$name running"
    elif container_exists "$name"; then miss "$name exists but is stopped ($DOCKER start $name)"
    else miss "$name missing"; fi
done

echo "2. Lab network isolation"
problems="$(lab_network_problems)"
if [ -z "$problems" ]; then pass "$LAB_NETWORK exists and Internal=true"; else miss "$problems"; fi
for name in "$COWRIE_CONTAINER" "$HTTP_CONTAINER"; do
    container_exists "$name" || continue
    problems="$(container_problems "$name")"
    if [ -z "$problems" ]; then pass "$name only on internal networks, no ports published"; else miss "$problems"; fi
done

echo "3. Ingress gateway design"
if [ -z "$LAN_IP" ]; then
    miss "Remote access not enabled. Run: ./scripts/remote_access.sh enable --lan-ip <Laptop 1 IP> --client <Laptop 2 IP>"
else
    problems="$(ingress_problems)"
    if [ -n "$problems" ]; then miss "$problems"
    elif [ "$MODE" = "public" ]; then
        pass "PUBLIC mode: gateway publishes only $LAN_IP:2222 and $LAN_IP:8080 (any client, rate limited)"
        mode_env="$($DOCKER inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$INGRESS_CONTAINER" 2>/dev/null | grep -E '^(ACCESS_MODE|MAX_)' | tr '\n' ' ')"
        [ -n "$mode_env" ] && note "gateway limits: $mode_env"
        note "Public reachability is NOT tested from here. Test from mobile data: http://<public IP>:8080 (./scripts/remote_access.sh public-ip)"
    else
        pass "LAN mode: gateway publishes only $LAN_IP:2222 and $LAN_IP:8080; allowed client $CLIENT_IP"
    fi
fi

echo "4. Host listening ports (administrator services must stay on 127.0.0.1)"
if command -v ss >/dev/null 2>&1; then
    while read -r addr; do
        port="${addr##*:}"
        case "$port" in
            5000|5173|4173)
                case "$addr" in
                    127.*|\[::1\]:*) pass "administrator service on $addr (loopback only)" ;;
                    *) miss "administrator service on $addr is reachable from the network. Restart it bound to 127.0.0.1 (never 'npm run dev -- --host')." ;;
                esac ;;
            *)
                case "$addr" in
                    0.0.0.0:*|\[::\]:*|\*:*) note "$addr listens on ALL interfaces (check it is not a honeypot port)" ;;
                    *) pass "listening on $addr" ;;
                esac ;;
        esac
    done < <(ss -ltnH 2>/dev/null | awk '{print $4}' | grep -E ':(2222|8080|5000|5173|4173)$' | sort -u)
    note "Docker-published ports may not appear in ss when the userland proxy is disabled; step 3 is authoritative."
else
    note "ss not available; skipped"
fi
if [ -n "$LAN_IP" ] && command -v curl >/dev/null 2>&1; then
    for port in 5173 5000 4173; do
        if curl -s -o /dev/null --max-time 2 "http://$LAN_IP:$port/"; then
            miss "Something answers on $LAN_IP:$port: the dashboard or API is exposed on the LAN"
        else
            pass "$LAN_IP:$port does not answer (dashboard/API not on the LAN address)"
        fi
    done
fi

echo "5. Firewall"
rules="$($IPTABLES -S DOCKER-USER 2>/dev/null | grep cybertrap-ingress || true)"
if [ "$MODE" = "public" ]; then
    note "Public mode: no client allowlist by design; the gateway enforces connection limits. Router must forward ONLY TCP 8080 and 2222."
elif [ -n "$rules" ]; then pass "DOCKER-USER allowlist rules present ($(echo "$rules" | wc -l))"
elif [ -n "$LAN_IP" ]; then note "No CyberTrap DOCKER-USER rules visible (needs sudo; or --no-firewall was used). The gateway allowlist still applies."
fi
if command -v ufw >/dev/null 2>&1; then note "ufw: $(sudo -n ufw status 2>/dev/null | head -n1 || echo 'status needs sudo') (Docker-published ports bypass ufw; DOCKER-USER rules are used instead)"; fi

echo "6. Backend"
code="$(command -v curl >/dev/null 2>&1 && curl -s -o /dev/null -w '%{http_code}' --max-time 3 http://127.0.0.1:5000/api/auth/me || echo 000)"
if [ "$code" = 200 ]; then
    pass "Flask administrator API answering on 127.0.0.1:5000 (sign-in required for data; not reachable from the LAN by design)"
else
    miss "Flask API not answering on 127.0.0.1:5000 (HTTP $code; start: python3 -m backend.app)"
fi

echo "7. Honeypot readiness (no session is created)"
if container_running "$COWRIE_CONTAINER"; then
    if listening_inside "$COWRIE_CONTAINER" 08AE; then pass "Cowrie listening on 2222 inside the lab"; else miss "Cowrie not listening on 2222"; fi
fi
if container_running "$HTTP_CONTAINER"; then
    if listening_inside "$HTTP_CONTAINER" 1F90; then pass "HTTP decoy listening on 8080 inside the lab"; else miss "HTTP decoy not listening on 8080"; fi
fi
if container_running "$INGRESS_CONTAINER"; then
    if listening_inside "$INGRESS_CONTAINER" 08AE && listening_inside "$INGRESS_CONTAINER" 1F90; then
        pass "Gateway listening on 2222 and 8080"
    else
        miss "Gateway not listening (logs: $DOCKER logs $INGRESS_CONTAINER)"
    fi
fi

echo "8. Client reachability"
note "Run on Laptop 2:  bash remote_client_check.sh ${LAN_IP:-<LAN_IP>}   (copy scripts/remote_client_check.sh there)"

echo "9. Source IP captured by CyberTrap"
if [ "$MODE" = "public" ]; then
    ./scripts/export_logs.sh >/dev/null 2>&1 || true
    "$PY" - <<'PYCHECK'
import sys
sys.path.insert(0, ".")
from backend.api.queries import connect
try:
    conn = connect()
except FileNotFoundError:
    print("  \033[1;33mNOTE\033[0m database not created yet: run ./run_pipeline.sh"); sys.exit(0)
rows = conn.execute("SELECT client_ip, COUNT(*) n, MAX(opened_at) FROM ingress_connections GROUP BY client_ip ORDER BY MAX(opened_at) DESC LIMIT 10").fetchall() \
    if conn.execute("SELECT 1 FROM sqlite_master WHERE name='ingress_connections'").fetchone() else []
if not rows:
    print("  \033[1;33mNOTE\033[0m no gateway connections stored yet")
for ip, n, last in rows:
    print(f"  client {ip}: {n} connection(s), latest {last}")
PYCHECK
elif [ -n "$CLIENT_IP" ]; then
    ./scripts/export_logs.sh >/dev/null 2>&1 || true
    "$PY" - "$CLIENT_IP" <<'EOF'
import sys
sys.path.insert(0, ".")
from backend.api.queries import connect
ip = sys.argv[1]
try:
    conn = connect()
except FileNotFoundError:
    print("  \033[1;33mNOTE\033[0m database not created yet: run ./run_pipeline.sh"); sys.exit(0)
def table(name):
    return conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone()
if table("ingress_connections"):
    n = conn.execute("SELECT COUNT(*), MAX(opened_at) FROM ingress_connections WHERE client_ip = ?", (ip,)).fetchone()
    print(f"  gateway connections from {ip}: {n[0]} (latest {n[1] or '-'})")
ssh = conn.execute("SELECT COUNT(*), MAX(last_seen) FROM sessions WHERE source_ip = ?", (ip,)).fetchone()
http = conn.execute("SELECT COUNT(*), MAX(last_seen) FROM http_sessions WHERE source_ip = ?", (ip,)).fetchone() if table("http_sessions") else (0, None)
label = "\033[1;32mPASS\033[0m" if (ssh[0] or http[0]) else "\033[1;33mNOTE\033[0m"
print(f"  {label} stored sessions with source IP {ip}: SSH {ssh[0]} (latest {ssh[1] or '-'}), HTTP {http[0]} (latest {http[1] or '-'})")
if not (ssh[0] or http[0]):
    print("        none yet: generate activity from Laptop 2, then wait for live_pipeline.sh (or run ./run_pipeline.sh)")
EOF
else
    note "Enable remote access first; then this step lists the stored sessions from the approved laptop."
fi

echo
if [ "$FAILS" -eq 0 ]; then ok "All required checks passed."; exit 0; fi
warn "$FAILS check(s) failed."
exit 1
