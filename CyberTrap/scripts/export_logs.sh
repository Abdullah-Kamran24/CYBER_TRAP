#!/usr/bin/env bash
# Phase 1: export honeypot logs from the containers into logs/.
#
# * Cowrie: copies the whole log directory (current and rotated files).
# * HTTP decoy: copies the event log from the persistent volume path and/or /tmp.
# * LAN ingress gateway (only while remote access is enabled): its connection
#   log goes to logs/ingress_connections.json (maps sessions to the real client IP).
# * New lines are merged into logs/cowrie.json and logs/http_events.json, so
#   history survives container restarts. Merging is idempotent.
#
# Usage: ./scripts/export_logs.sh
set -euo pipefail
source "$(dirname "$0")/common.sh"
cd "$PROJECT_ROOT"

umask 077
mkdir -p logs
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
PY="$(python_bin)"

COWRIE_DIRS=(
    ${COWRIE_LOG_DIR:-}
    /cowrie/cowrie-git/var/log/cowrie
    /home/cowrie/cowrie/var/log/cowrie
    /cowrie/var/log/cowrie
)
HTTP_PATHS=(
    ${HTTP_LOG_PATH:-}
    /var/log/cybertrap/http_events.json
    /tmp/http_events.json
)

# ------------------------------------------------------------------ Cowrie
if container_exists "$COWRIE_CONTAINER"; then
    found=""
    for dir in "${COWRIE_DIRS[@]}"; do
        [ -n "$dir" ] || continue
        rm -rf "$TMP/cowrie" && mkdir -p "$TMP/cowrie"
        # Stream as tar so the copied files belong to the current user, not root.
        if $DOCKER cp "$COWRIE_CONTAINER:$dir" - 2>/dev/null | tar -x -C "$TMP/cowrie" --strip-components=1 2>/dev/null \
            && [ -n "$(ls -A "$TMP/cowrie")" ]; then
            found="$dir"
            break
        fi
    done
    if [ -n "$found" ]; then
        # Rotated files first (oldest first), then the current log.
        mapfile -t parts < <(find "$TMP/cowrie" -maxdepth 1 -type f -name 'cowrie.json.*' ! -name '*.gz' | sort)
        [ -f "$TMP/cowrie/cowrie.json" ] && parts+=("$TMP/cowrie/cowrie.json")
        if [ "${#parts[@]}" -gt 0 ]; then
            # One file after another, forcing a newline between files.
            for part in "${parts[@]}"; do cat "$part"; echo; done > "$TMP/cowrie_export.json"
            "$PY" scripts/merge_logs.py "$TMP/cowrie_export.json" logs/cowrie.json
            ok "Cowrie logs exported from $COWRIE_CONTAINER:$found"
        else
            warn "Cowrie log directory found but no cowrie.json yet. Generate activity first."
        fi
    else
        warn "Cowrie log directory not found. Set COWRIE_LOG_DIR (find it with: $DOCKER exec $COWRIE_CONTAINER find / -name cowrie.json 2>/dev/null)."
    fi
else
    warn "Container $COWRIE_CONTAINER not found. Run ./scripts/lab_setup.sh"
fi

# -------------------------------------------------------------------- HTTP
if container_exists "$HTTP_CONTAINER"; then
    exported=0
    for path in "${HTTP_PATHS[@]}"; do
        [ -n "$path" ] || continue
        target="$TMP/http_$(echo "$path" | tr '/' '_')"
        if $DOCKER cp "$HTTP_CONTAINER:$path" - 2>/dev/null | tar -x -O > "$target" 2>/dev/null \
            && [ -s "$target" ]; then
            "$PY" scripts/merge_logs.py "$target" logs/http_events.json
            ok "HTTP events exported from $HTTP_CONTAINER:$path"
            exported=1
        fi
    done
    [ "$exported" = 1 ] || warn "No HTTP event log in $HTTP_CONTAINER yet. Visit the decoy first."
else
    warn "Container $HTTP_CONTAINER not found. Run ./scripts/lab_setup.sh"
fi

# ------------------------------------------------------- LAN ingress gateway
# Only present while ./scripts/remote_access.sh is enabled (or until disabled).
if container_exists "$INGRESS_CONTAINER"; then
    target="$TMP/ingress.json"
    if $DOCKER cp "$INGRESS_CONTAINER:/var/log/cybertrap/ingress.json" - 2>/dev/null | tar -x -O > "$target" 2>/dev/null \
        && [ -s "$target" ]; then
        "$PY" scripts/merge_logs.py "$target" logs/ingress_connections.json
        ok "Ingress gateway connection log exported from $INGRESS_CONTAINER"
    else
        warn "No connection log in $INGRESS_CONTAINER yet."
    fi
fi

info "Next step: ./run_pipeline.sh"
