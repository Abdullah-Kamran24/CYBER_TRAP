#!/usr/bin/env bash
# Safe demo reset: start the next demonstration with an empty attack dataset.
#
# Clears, after a timestamped backup and an explicit confirmation:
#   * attack records in SQLite (sessions, events, risk, fingerprints, GeoIP,
#     attack chains, behaviour, ML results, HTTP sessions, deception events and
#     alerts, attacker risk, notifications, lab runs/attackers, ingress
#     connections) and the log read positions (ingest_state)
#   * the local merged logs: logs/cowrie.json (+ rotated copies),
#     logs/http_events.json, logs/ingress_connections.json, logs/lab_manifest.jsonl
#   * the honeypot logs INSIDE the Docker volumes (truncated in place on the
#     Ubuntu host, found with `docker inspect`), so old events cannot be
#     exported and imported again
#
# Never touched: containers, networks, volumes (only the log files inside them
# are emptied), Cowrie/HTTP configuration, source code, venv, ML models and
# training data, logs/remote_access.env, lab/live status files, administrator
# accounts and the administrator audit log, the database schema.
#
# Usage:
#   ./scripts/reset_demo_data.sh --dry-run    show exactly what would be cleared
#   ./scripts/reset_demo_data.sh              reset (asks you to type RESET)
#   ./scripts/reset_demo_data.sh --yes        reset without the prompt
set -euo pipefail
source "$(dirname "$0")/common.sh"
cd "$PROJECT_ROOT"
PY="$(python_bin)"

DRY=0; ASSUME_YES=0
for arg in "$@"; do
    case "$arg" in
        --dry-run) DRY=1 ;;
        --yes) ASSUME_YES=1 ;;
        -h|--help) sed -n '2,25p' "$0"; exit 0 ;;
        *) fail "Unknown option: $arg" ;;
    esac
done

LOG_DIR="${CYBERTRAP_LOG_DIR:-$PROJECT_ROOT/logs}"
LOCAL_LOGS=("$LOG_DIR/cowrie.json" "$LOG_DIR/http_events.json" "$LOG_DIR/ingress_connections.json" \
            "$LOG_DIR/lab_manifest.jsonl" "$LOG_DIR/live_pipeline.last" "$LOG_DIR/live_export.err"
            "$LOG_DIR/risk_updates.log")
# Rotated local Cowrie copies have an exact date suffix.
while IFS= read -r f; do LOCAL_LOGS+=("$f"); done < <(
    find "$LOG_DIR" -maxdepth 1 -type f -regextype posix-extended -regex '.*/cowrie\.json\.[0-9]{4}-[0-9]{2}-[0-9]{2}' 2>/dev/null | sort)

# ------------------------------------------------------------- volume logs
# container|mount destination|relative log dir|filename regex
VOLUME_LOGS=(
    "$COWRIE_CONTAINER|/cowrie/cowrie-git/var|log/cowrie|^cowrie\.json(\.[0-9]{4}-[0-9]{2}-[0-9]{2})?$"
    "$HTTP_CONTAINER|/var/log/cybertrap|.|^http_events\.json$"
    "$INGRESS_CONTAINER|/var/log/cybertrap|.|^ingress\.json$"
)
mount_source() { $DOCKER inspect -f "{{range .Mounts}}{{if eq .Destination \"$2\"}}{{.Source}}{{end}}{{end}}" "$1" 2>/dev/null; }
SUDO=""; [ "$(id -u)" -eq 0 ] || SUDO="sudo"

VOLUME_FILES=()
for spec in "${VOLUME_LOGS[@]}"; do
    IFS='|' read -r name dest rel pattern <<< "$spec"
    container_exists "$name" || { info "$name not present (skipped)"; continue; }
    src="$(mount_source "$name" "$dest")"
    if [ -z "$src" ]; then
        warn "$name has no volume mounted at $dest; its log cannot be found on the host (skipped)"
        continue
    fi
    dir="$src/$rel"
    while IFS= read -r file; do
        [[ "$(basename "$file")" =~ $pattern ]] && VOLUME_FILES+=("$name|$file")
    done < <($SUDO find "$dir" -maxdepth 1 -type f 2>/dev/null | sort)
done

# An older decoy image wrote to /tmp inside the container (no volume). The
# export script still reads it, so an old copy there is emptied too.
LEGACY_HTTP_TMP=0
if container_exists "$HTTP_CONTAINER" && $DOCKER cp "$HTTP_CONTAINER:/tmp/http_events.json" - 2>/dev/null | tar -t >/dev/null 2>&1; then
    LEGACY_HTTP_TMP=1
fi

# ------------------------------------------------------------------ plan
info "Database records that will be cleared:"
"$PY" -m backend.reset --plan
info "Local log files that will be emptied (kept as empty files):"
for f in "${LOCAL_LOGS[@]}"; do [ -f "$f" ] && printf '    %8s bytes  %s\n' "$(stat -c %s "$f")" "$f"; done
info "Honeypot log files inside Docker volumes that will be emptied:"
if [ "${#VOLUME_FILES[@]}" -eq 0 ]; then echo "    (none found)"; fi
for item in "${VOLUME_FILES[@]}"; do printf '    %8s bytes  %s (%s)\n' "$($SUDO stat -c %s "${item#*|}")" "${item#*|}" "${item%%|*}"; done
[ "$LEGACY_HTTP_TMP" = 0 ] || echo "    $HTTP_CONTAINER:/tmp/http_events.json (old log location inside the container)"
info "Kept: containers, networks, volumes, configuration, source, venv, ML models and training data,"
info "      logs/remote_access.env, lab_status.json, live_pipeline.status, admin accounts and audit log."

if [ "$DRY" = 1 ]; then ok "Dry run: nothing was changed."; exit 0; fi
if [ "$ASSUME_YES" != 1 ]; then
    read -r -p "Type RESET to clear the demo data listed above: " answer
    [ "$answer" = "RESET" ] || { info "Cancelled; nothing changed."; exit 0; }
fi

# ------------------------------------------------- pause the live pipeline
LIVE_PIDS="$(pgrep -f 'scripts/live_pipeline.sh' || true)"
if [ -n "$LIVE_PIDS" ]; then
    info "Stopping the live pipeline (PID $LIVE_PIDS) so no collector writes during the reset"
    kill -TERM $LIVE_PIDS 2>/dev/null || true
fi
for _ in $(seq 1 60); do
    pgrep -f 'scripts/live_pipeline.sh|run_pipeline.sh' >/dev/null || break
    sleep 1
done
pgrep -f 'run_pipeline.sh' >/dev/null && fail "A pipeline run is still active. Stop it and run the reset again (nothing changed)."

# ----------------------------------------------------------------- backup
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
BACKUP="$PROJECT_ROOT/backups/demo_reset_$STAMP"
mkdir -p "$BACKUP/logs" "$BACKUP/volumes"
"$PY" - "$BACKUP/cybertrap.db" <<'EOF'
import sqlite3, sys
from backend.database import DB_PATH
if DB_PATH.exists():
    src = sqlite3.connect(DB_PATH); dst = sqlite3.connect(sys.argv[1])
    src.backup(dst); dst.close(); src.close()
    print(f"[OK] Database backup: {sys.argv[1]}")
EOF
for f in "${LOCAL_LOGS[@]}"; do [ -f "$f" ] && cp -p "$f" "$BACKUP/logs/"; done
for item in "${VOLUME_FILES[@]}"; do
    file="${item#*|}"
    $SUDO cat "$file" > "$BACKUP/volumes/${item%%|*}__$(basename "$file")"
done
ok "Backup written to $BACKUP"

# ------------------------------------------------------------------ clear
for f in "${LOCAL_LOGS[@]}"; do [ -f "$f" ] && : > "$f"; done
ok "Local logs emptied"
for item in "${VOLUME_FILES[@]}"; do
    # Truncate in place: owner, permissions and the open file handle stay valid.
    $SUDO truncate -s 0 "${item#*|}"
done
[ "${#VOLUME_FILES[@]}" -eq 0 ] || ok "Honeypot volume logs emptied (${#VOLUME_FILES[@]} files)"
if [ "$LEGACY_HTTP_TMP" = 1 ]; then
    $DOCKER cp "$HTTP_CONTAINER:/tmp/http_events.json" - 2>/dev/null | tar -x -O > "$BACKUP/volumes/${HTTP_CONTAINER}__tmp_http_events.json" || true
    EMPTY_DIR="$(mktemp -d)"; : > "$EMPTY_DIR/http_events.json"
    $DOCKER cp "$EMPTY_DIR/http_events.json" "$HTTP_CONTAINER:/tmp/http_events.json" && ok "Old /tmp decoy log emptied"
    rm -rf "$EMPTY_DIR"
fi

"$PY" -m backend.reset --apply

# --------------------------------------------- reinitialise and verify
"$PY" -m backend.intelligence.setup_intelligence >/dev/null
"$PY" -m backend.migrations
"$PY" -c "from backend.deception.setup_deception import setup_deception; setup_deception()" >/dev/null

problems=0
"$PY" -m backend.reset --verify || problems=1
for f in "${LOCAL_LOGS[@]}"; do
    if [ -s "$f" ]; then warn "Not empty: $f"; problems=1; fi
done
for item in "${VOLUME_FILES[@]}"; do
    size="$($SUDO stat -c %s "${item#*|}")"
    if [ "$size" != 0 ]; then warn "Not empty (${size} bytes; new activity?): ${item#*|}"; problems=1; fi
done

# Prove that nothing old is re-imported: export and analyse once.
info "Re-checking: export the honeypot logs and run the pipeline once"
bash ./scripts/export_logs.sh >/dev/null 2>&1 || warn "Log export failed (is the lab running?)"
bash ./run_pipeline.sh --quiet >/dev/null 2>&1 || warn "Pipeline run failed; see ./run_pipeline.sh"
if ! "$PY" -m backend.reset --verify; then
    warn "Records appeared after export: either new honeypot activity happened during the reset or a log was not emptied."
    problems=1
fi

if [ -n "$LIVE_PIDS" ]; then
    bash ./scripts/live_pipeline.sh start || warn "Restart failed; start it with: ./scripts/live_pipeline.sh start"
else
    info "Start live collection when ready: ./scripts/live_pipeline.sh start"
fi

if [ "$problems" = 0 ]; then
    ok "Demo reset complete and verified: database and logs contain no previous attack records."
else
    fail "Reset finished with warnings (see above). Backup: $BACKUP"
fi
