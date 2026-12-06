#!/usr/bin/env bash
# Read-only public IP and CGNAT diagnostics for Laptop 1 (the CyberTrap server).
#
# Shows:
#   * local IPv4 addresses and the active (default-route) interface
#   * the default gateway (your router)
#   * the public IPv4 address of this internet connection, asked from a public
#     IP-check service (https://api.ipify.org, fallback https://icanhazip.com)
#   * whether each address is private, CGNAT-shared or publicly routable
#
# It changes NOTHING: no firewall, router, Docker or tunnel settings. The
# result is also written to logs/public_ip.json so the private dashboard
# (Lab Management / Settings) can show it. Flask only reads that file.
#
# IMPORTANT: the detected public IP belongs to the internet CONNECTION. It does
# not prove that the honeypots are reachable from the internet. That needs
# router port forwarding (TCP 8080 and 2222 only) and no CGNAT, and must be
# confirmed from a genuinely external network (for example mobile data).
#
# Usage:
#   ./scripts/public_ip_check.sh             full check (one HTTPS request to the IP service)
#   ./scripts/public_ip_check.sh --offline   local addresses only, no internet request
#   (also available as: ./scripts/remote_access.sh public-ip)
set -uo pipefail
source "$(dirname "$0")/common.sh"
cd "$PROJECT_ROOT"
PY="$(python_bin)"
IP_CMD="${IP_CMD:-ip}"
CURL="${CURL:-curl}"
SERVICES="${CYBERTRAP_IP_SERVICES:-https://api.ipify.org https://icanhazip.com}"
OUT_DIR="${CYBERTRAP_LOG_DIR:-$PROJECT_ROOT/logs}"
OFFLINE=0
case "${1:-}" in
    --offline) OFFLINE=1 ;;
    -h|--help) sed -n '2,24p' "$0"; exit 0 ;;
    "") ;;
    *) fail "Unknown option: $1 (use --offline)" ;;
esac

classify() {
    "$PY" -c 'import ipaddress,sys
try:
    a=ipaddress.ip_address(sys.argv[1].strip())
except ValueError:
    print("invalid"); sys.exit()
if a.version!=4: print("ipv6")
elif a in ipaddress.ip_network("100.64.0.0/10"): print("cgnat-shared")
elif a.is_loopback: print("loopback")
elif a.is_link_local: print("link-local")
elif a.is_private: print("private")
elif a.is_global: print("public")
else: print("reserved")' "$1"
}

info "1. Local network (this laptop)"
LOCAL_IPS=""
IFACE=""; ROUTER=""
if command -v "$IP_CMD" >/dev/null 2>&1; then
    while read -r name addr; do
        [ -n "$addr" ] || continue
        ipaddr="${addr%%/*}"
        kind="$(classify "$ipaddr")"
        case "$name" in docker*|br-*|veth*) kind="$kind, Docker bridge (not a LAN address)" ;; esac
        printf '    %-14s %-18s %s\n' "$name" "$ipaddr" "$kind"
        case "$name" in lo|docker*|br-*|veth*) ;; *) LOCAL_IPS="$LOCAL_IPS $ipaddr" ;; esac
    done < <("$IP_CMD" -o -4 addr show 2>/dev/null | awk '{print $2, $4}')
    read -r ROUTER IFACE < <("$IP_CMD" route show default 2>/dev/null | awk '/^default/ {for (i=1;i<=NF;i++) {if ($i=="via") g=$(i+1); if ($i=="dev") d=$(i+1)}; print g, d; exit}')
else
    warn "'ip' command not found (package iproute2); local addresses skipped"
fi
LAN_IP=""
if [ -n "$IFACE" ]; then
    LAN_IP="$("$IP_CMD" -o -4 addr show dev "$IFACE" 2>/dev/null | awk '{split($4,a,"/"); print a[1]; exit}')"
    ok "Active interface: $IFACE   LAN IP: ${LAN_IP:-unknown}   Router (default gateway): ${ROUTER:-unknown}"
else
    warn "No default route found: this laptop is not connected to a network."
fi

PUBLIC_IP=""; SERVICE_USED=""
info "2. Public IPv4 address of this internet connection"
if [ "$OFFLINE" = 1 ]; then
    info "--offline: skipped"
else
    for service in $SERVICES; do
        candidate="$("$CURL" -4 -s --max-time 6 "$service" 2>/dev/null | tr -d '[:space:]')"
        if [ -n "$candidate" ] && [ "$(classify "$candidate")" != "invalid" ]; then
            PUBLIC_IP="$candidate"; SERVICE_USED="$service"; break
        fi
    done
    if [ -n "$PUBLIC_IP" ]; then
        ok "Public IPv4: $PUBLIC_IP  ($(classify "$PUBLIC_IP"); reported by $SERVICE_USED)"
    else
        warn "Could not ask an IP-check service (no internet, DNS or firewall problem). Try: curl -4 https://api.ipify.org"
    fi
fi

info "3. Assessment"
CGNAT="unknown"
LAN_KIND="$( [ -n "$LAN_IP" ] && classify "$LAN_IP" || echo unknown)"
PUB_KIND="$( [ -n "$PUBLIC_IP" ] && classify "$PUBLIC_IP" || echo unknown)"
if [ "$LAN_KIND" = "cgnat-shared" ] || [ "$PUB_KIND" = "cgnat-shared" ]; then
    CGNAT="likely"
    warn "A 100.64.0.0/10 address was found: this connection is behind CGNAT (carrier-grade NAT)."
elif [ "$PUB_KIND" = "public" ]; then
    CGNAT="check router"
    info "The public IP is publicly routable. CGNAT is still possible: compare it with your router's WAN IPv4 (below)."
fi
cat <<EOF

    How to finish the CGNAT check (manual, read-only):
      1. Open the router page in a browser on Laptop 1: http://${ROUTER:-<router IP>}
      2. Find "WAN IPv4", "Internet IP" or "Public IP" on the status page.
      3. Compare it with the public IP above (${PUBLIC_IP:-not detected}):
           same address              -> no CGNAT; router port forwarding can work
           different, or 100.64.x.x,
           10.x, 172.16-31.x, 192.168.x -> CGNAT or double NAT; port forwarding on your
                                          router will NOT make the honeypots reachable.
    With CGNAT, use an alternative (not set up automatically):
      * a small VPS with its own public IPv4 running the honeypots, or
      * a tunnel that forwards ONLY TCP 8080 and 2222 to Laptop 1 (never 5173, 5000 or 22).
    University and office networks usually block incoming connections completely.

    The public IP changes when Laptop 1 joins another network. Run this check
    again after every network change and share the new address with testers:
        HTTP: http://${PUBLIC_IP:-YOUR_PUBLIC_IP}:8080      SSH: ssh -p 2222 <user>@${PUBLIC_IP:-YOUR_PUBLIC_IP}
    This does NOT mean the honeypots are reachable yet: public mode must be
    enabled (./scripts/remote_access.sh enable-public), the router must forward
    TCP 8080 and 2222 to ${LAN_IP:-<LAN IP>}, and a test from mobile data must succeed.
EOF

mkdir -p "$OUT_DIR"
"$PY" - "$OUT_DIR/public_ip.json" "$PUBLIC_IP" "$PUB_KIND" "$LAN_IP" "$LAN_KIND" "$IFACE" "$ROUTER" "$CGNAT" "$SERVICE_USED" "$LOCAL_IPS" <<'EOF'
import json, os, sys
from datetime import datetime, timezone
path, public, pkind, lan, lkind, iface, router, cgnat, service, local = sys.argv[1:11]
data = {
    "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    "public_ip": public or None, "public_ip_class": pkind, "service": service or None,
    "lan_ip": lan or None, "lan_ip_class": lkind, "interface": iface or None, "router": router or None,
    "local_ips": local.split(), "cgnat": cgnat,
    "reachable_verified": False,
    "note": "The public IP belongs to the internet connection. Reachability is only proven by a test from an external network.",
}
tmp = path + ".tmp"
with open(tmp, "w", encoding="utf-8") as handle:
    json.dump(data, handle, indent=1)
os.replace(tmp, path)
EOF
info "Saved for the dashboard: ${OUT_DIR#$PROJECT_ROOT/}/public_ip.json"
