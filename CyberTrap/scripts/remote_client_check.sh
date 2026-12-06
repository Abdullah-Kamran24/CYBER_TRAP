#!/usr/bin/env bash
# Run on LAPTOP 2 (the approved demo laptop, Ubuntu). It does not need the
# CyberTrap project: copy only this file.
#
#   bash remote_client_check.sh 192.168.1.10        (Laptop 1's LAN IP)
#
# Checks that the CyberTrap ingress on Laptop 1 is reachable from this laptop
# and prints this laptop's address as seen on the LAN. It reads the SSH banner
# (this creates one short Cowrie session with no login) and requests the HTTP
# decoy's unlogged /healthz endpoint. It never attempts a login.
set -uo pipefail

SERVER="${1:-}"
[ -n "$SERVER" ] || { echo "Usage: bash remote_client_check.sh <Laptop 1 LAN IP or public IP>"; exit 2; }

echo "This laptop's address towards $SERVER: $(ip -o route get "$SERVER" 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p')"
echo "(Laptop 1 must have enabled exactly this address: ./scripts/remote_access.sh enable --client <it>)"

if banner="$(timeout 5 bash -c "exec 3<>/dev/tcp/$SERVER/2222; head -c 64 <&3" 2>/dev/null)" && [ -n "$banner" ]; then
    echo "PASS SSH 2222 reachable: ${banner%%$'\r'*}"
else
    echo "FAIL SSH 2222 not reachable (gateway down, wrong IP, or this laptop is not the approved client)"
fi

if command -v curl >/dev/null 2>&1; then
    if curl -fsS --max-time 5 "http://$SERVER:8080/healthz" >/dev/null 2>&1; then
        echo "PASS HTTP 8080 reachable"
    else
        echo "FAIL HTTP 8080 not reachable"
    fi
    # The administrator dashboard and API must NOT be reachable from this laptop.
    for port in 5173 5000 4173; do
        if curl -s -o /dev/null --max-time 3 "http://$SERVER:$port/"; then
            echo "FAIL port $port answers: the administrator dashboard/API is exposed. Tell the administrator."
        else
            echo "PASS port $port closed (administrator dashboard is not reachable from here)"
        fi
    done
else
    echo "NOTE curl not installed: sudo apt install curl"
fi

cat <<EOF

Demonstration:
  ssh -p 2222 root@$SERVER          (a wrong password fails; demo password Corvane@2026;
                                     then whoami, pwd, ls, cat admin_passwords.txt, cat config.txt, exit)
  Browser: http://$SERVER:8080/     (fake company portal; demo account j.harper@corvane.lab / Harbor#2026,
                                     then open and download the documents)
  curl -H "X-API-Key: <api_key from config.txt or database_backup.sql>" http://$SERVER:8080/api/v1/integrations/status
EOF
