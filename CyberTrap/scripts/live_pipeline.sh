#!/usr/bin/env bash
# Near-real-time collection for the live dashboard (the ONE CyberTrap pipeline loop).
#
# Every INTERVAL seconds (default 5): export the honeypot logs and, only when
# something new was captured, run the analysis pipeline (./run_pipeline.sh).
# The dashboard's live stream (/api/stream) then shows the new events, risk
# changes and notifications without a browser refresh.
#
# Safe to stop and restart at any time: imports are de-duplicated (unique
# event keys) and each log's read position is remembered in the database, so
# no stored event is lost or counted twice.
#
# Usage (run on Laptop 1, in the project folder):
#   ./scripts/live_pipeline.sh              run in this terminal (Ctrl+C stops it)
#   ./scripts/live_pipeline.sh start        run in the background
#   ./scripts/live_pipeline.sh status       running or not, last run, last error
#   ./scripts/live_pipeline.sh logs         last 50 log lines   (logs -f: follow live)
#   ./scripts/live_pipeline.sh stop         stop the background loop safely
#   ./scripts/live_pipeline.sh restart      stop + start
#   INTERVAL=10 ./scripts/live_pipeline.sh start
#   ./scripts/live_pipeline.sh --no-export  analyse logs/ only (no Docker access needed)
#
# Files (logs/): live_pipeline.log (history, rotated at 5 MB), live_pipeline.status
# (read by the dashboard), live_pipeline.pid, live_pipeline.last (output of the
# last analysis run), live_export.err, risk_updates.log ([CYBERTRAP RISK UPDATE] blocks).
set -uo pipefail
source "$(dirname "$0")/common.sh"
cd "$PROJECT_ROOT"

INTERVAL="${INTERVAL:-5}"
LOG_DIR="${CYBERTRAP_LOG_DIR:-logs}"
STATUS_FILE="$LOG_DIR/live_pipeline.status"
PID_FILE="$LOG_DIR/live_pipeline.pid"
LOG_FILE="$LOG_DIR/live_pipeline.log"
RISK_FILE="$LOG_DIR/risk_updates.log"
mkdir -p "$LOG_DIR"

usage() { sed -n '2,25p' "$0"; exit "${1:-0}"; }

running_pid() {
    local pid
    pid="$(cat "$PID_FILE" 2>/dev/null || true)"
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null && tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | grep -q 'live_pipeline.sh'; then
        echo "$pid"
        return 0
    fi
    return 1
}

json_field() { sed -n "s/.*\"$1\":\"\\{0,1\\}\\([^\",}]*\\).*/\\1/p" "$STATUS_FILE" 2>/dev/null | head -n1; }

cmd_status() {
    local pid
    if pid="$(running_pid)"; then
        ok "Live pipeline RUNNING in the background (PID $pid)"
    elif pgrep -f 'scripts/live_pipeline.sh( run| --no-export)?$' >/dev/null 2>&1; then
        ok "Live pipeline running in a terminal (foreground)"
    else
        warn "Live pipeline is NOT running. Start it: ./scripts/live_pipeline.sh start"
    fi
    if [ -f "$STATUS_FILE" ]; then
        info "State: $(json_field state) | checked: $(json_field checked_at) | last analysis: $(json_field last_run_at) | interval: $(json_field interval_seconds)s"
        local err
        err="$(json_field last_error)"
        [ -n "$err" ] && warn "Last error ($(json_field last_error_at)): $err  -> details: $LOG_DIR/live_pipeline.last"
    else
        info "No status file yet ($STATUS_FILE)."
    fi
    info "Log: $LOG_FILE   (./scripts/live_pipeline.sh logs -f)"
}

cmd_start() {
    local pid
    if pid="$(running_pid)"; then ok "Already running (PID $pid)"; return 0; fi
    [[ "$INTERVAL" =~ ^[0-9]+$ ]] && [ "$INTERVAL" -ge 2 ] && [ "$INTERVAL" -le 300 ] || fail "INTERVAL must be 2-300 seconds"
    INTERVAL="$INTERVAL" nohup bash "$PROJECT_ROOT/scripts/live_pipeline.sh" run "$@" >> "$LOG_DIR/live_pipeline.out" 2>&1 &
    echo "$!" > "$PID_FILE"
    sleep 1
    if running_pid >/dev/null; then
        ok "Live pipeline started in the background (PID $(cat "$PID_FILE"), every ${INTERVAL}s)"
        info "Check it: ./scripts/live_pipeline.sh status    Follow it: ./scripts/live_pipeline.sh logs -f"
    else
        rm -f "$PID_FILE"
        fail "The live pipeline exited immediately. See $LOG_DIR/live_pipeline.out"
    fi
}

cmd_stop() {
    local pid i
    if ! pid="$(running_pid)"; then
        info "No background live pipeline is running."
        rm -f "$PID_FILE"
        return 0
    fi
    kill -TERM "$pid" 2>/dev/null || true
    for i in $(seq 1 30); do
        kill -0 "$pid" 2>/dev/null || break
        sleep 1
    done
    if kill -0 "$pid" 2>/dev/null; then
        fail "PID $pid did not stop within 30 s (an analysis run may be long). Try again, or: kill $pid"
    fi
    rm -f "$PID_FILE"
    ok "Live pipeline stopped (stored events are kept; restart any time)."
}

cmd_logs() {
    [ -f "$LOG_FILE" ] || { info "No log yet: $LOG_FILE"; return 0; }
    if [ "${1:-}" = "-f" ]; then tail -n 50 -f "$LOG_FILE"; else tail -n 50 "$LOG_FILE"; fi
}

case "${1:-}" in
    start) shift; cmd_start "$@"; exit $? ;;
    stop) cmd_stop; exit $? ;;
    restart) shift; cmd_stop && cmd_start "$@"; exit $? ;;
    status) cmd_status; exit 0 ;;
    logs) shift; cmd_logs "$@"; exit 0 ;;
    -h|--help) usage 0 ;;
    run) shift ;;
    ""|--no-export) ;;
    *) usage 1 ;;
esac

# ------------------------------------------------------------------ the loop
EXPORT=1
[ "${1:-}" = "--no-export" ] && EXPORT=0
[[ "$INTERVAL" =~ ^[0-9]+$ ]] && [ "$INTERVAL" -ge 2 ] && [ "$INTERVAL" -le 300 ] || fail "INTERVAL must be 2-300 seconds"
if pid="$(running_pid)" && [ "$pid" != "$$" ]; then
    fail "A background live pipeline is already running (PID $pid). Use: ./scripts/live_pipeline.sh status"
fi
echo "$$" > "$PID_FILE"

LOG_FILES=(logs/cowrie.json logs/http_events.json logs/ingress_connections.json logs/lab_manifest.jsonl)
LAST_RUN=""; LAST_ERROR=""; LAST_ERROR_AT=""; RUNS=0; FAILURES=0

log() {
    # Rotate at 5 MB (one old copy kept), then append a timestamped, colour-free line.
    if [ -f "$LOG_FILE" ] && [ "$(stat -c %s "$LOG_FILE" 2>/dev/null || echo 0)" -gt 5242880 ]; then
        mv -f "$LOG_FILE" "$LOG_FILE.1"
    fi
    printf '%s %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" | sed 's/\x1b\[[0-9;]*m//g' >> "$LOG_FILE"
}

signature() {
    local file
    for file in "${LOG_FILES[@]}"; do
        if [ -f "$file" ]; then stat -c '%n %s %Y' "$file"; else echo "$file -"; fi
    done
}

json_escape() { printf '%s' "$1" | tr -d '\000-\037' | sed 's/\\/\\\\/g; s/"/\\"/g' | cut -c1-300; }

write_status() {
    printf '{"state":"%s","checked_at":"%s","last_run_at":"%s","interval_seconds":%s,"pid":%s,"runs":%s,"failures":%s,"last_error":"%s","last_error_at":"%s"}\n' \
        "$1" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$LAST_RUN" "$INTERVAL" "$$" "$RUNS" "$FAILURES" \
        "$(json_escape "$LAST_ERROR")" "$LAST_ERROR_AT" > "$STATUS_FILE.tmp" \
        && mv "$STATUS_FILE.tmp" "$STATUS_FILE"
}

# Risk updates are written by backend/detection/attacker_risk.py; print only
# what was added since this loop started (no replay of old updates).
RISK_OFFSET="$(stat -c %s "$RISK_FILE" 2>/dev/null || echo 0)"
show_risk_updates() {
    local size
    size="$(stat -c %s "$RISK_FILE" 2>/dev/null || echo 0)"
    [ "$size" -lt "$RISK_OFFSET" ] && RISK_OFFSET=0   # file was reset
    [ "$size" -gt "$RISK_OFFSET" ] || return 0
    tail -c +"$((RISK_OFFSET + 1))" "$RISK_FILE" | while IFS= read -r line; do
        case "$line" in
            *"WARNING:"*) printf '\033[1;31m%s\033[0m\n' "$line" ;;
            "[CYBERTRAP RISK UPDATE]") printf '\033[1;33m%s\033[0m\n' "$line" ;;
            *) printf '%s\n' "$line" ;;
        esac
        log "$line"
    done
    RISK_OFFSET="$size"
}

stop_loop() {
    write_status stopped
    log "stopped (signal)"
    [ "$(cat "$PID_FILE" 2>/dev/null)" = "$$" ] && rm -f "$PID_FILE"
    echo
    info "Live pipeline stopped."
    exit 0
}
trap stop_loop INT TERM

info "Live pipeline: every ${INTERVAL}s ($( [ "$EXPORT" = 1 ] && echo 'export + ' )analyse when logs change). Ctrl+C to stop."
log "started (PID $$, interval ${INTERVAL}s, export=$EXPORT)"
LAST=""
FIRST=1
while true; do
    if [ "$EXPORT" = 1 ]; then
        if ! bash ./scripts/export_logs.sh >/dev/null 2>"$LOG_DIR/live_export.err"; then
            warn "Log export failed (see $LOG_DIR/live_export.err)"
            log "export failed: $(tail -n 3 "$LOG_DIR/live_export.err" | tr '\n' ' ' | cut -c1-300)"
        fi
        write_lab_status_json 2>/dev/null || true
    fi
    CURRENT="$(signature)"
    if [ "$CURRENT" != "$LAST" ] || [ "$FIRST" = 1 ]; then
        write_status running
        if bash ./run_pipeline.sh --quiet > "$LOG_DIR/live_pipeline.last" 2>&1; then
            LAST_RUN="$(date -u +%Y-%m-%dT%H:%M:%SZ)"; RUNS=$((RUNS + 1))
            summary="$(tr '\n' ' ' < "$LOG_DIR/live_pipeline.last" | sed 's/\x1b\[[0-9;]*m//g' | cut -c1-200)"
            ok "$(date +%H:%M:%S) new activity analysed: $summary"
            log "analysed: $summary"
            show_risk_updates
            write_status idle
        else
            FAILURES=$((FAILURES + 1))
            PREVIOUS_ERROR="$LAST_ERROR"
            LAST_ERROR="$(grep -v '^\s*$' "$LOG_DIR/live_pipeline.last" | tail -n 1 | sed 's/\x1b\[[0-9;]*m//g')"
            LAST_ERROR_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
            # A new error is always shown; the same error again only every 30th time (no log flood).
            if [ "$LAST_ERROR" != "$PREVIOUS_ERROR" ] || [ $((FAILURES % 30)) -eq 0 ]; then
                warn "$(date +%H:%M:%S) pipeline failed: ${LAST_ERROR:-unknown error} (details: $LOG_DIR/live_pipeline.last)"
                log "FAILED (#$FAILURES): $(tail -n 15 "$LOG_DIR/live_pipeline.last" | sed 's/\x1b\[[0-9;]*m//g' | tr '\n' '|' | cut -c1-1500)"
            fi
            write_status failed
            # The logs did not change position in the database; retry on the next round.
            CURRENT=""
        fi
        LAST="$CURRENT"
        FIRST=0
    else
        write_status idle
    fi
    sleep "$INTERVAL" &
    wait $!
done
