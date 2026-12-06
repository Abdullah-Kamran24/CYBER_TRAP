#!/usr/bin/env bash
# Complete, timestamped backup of the CyberTrap project BEFORE an update.
#
# Creates backups/full_<timestamp>/ containing:
#   * project.tar.gz   source code, scripts, configuration, docs, logs/, reports/,
#                      ML model and training data, honeypot configuration
#                      (re-creatable folders are skipped: venv/, frontend/node_modules/,
#                      frontend/dist/, backups/, __pycache__/)
#   * cybertrap.db     a consistent copy of the SQLite database (SQLite backup API,
#                      safe while the dashboard or pipeline is running)
#   * SHA256SUMS       checksums of both files
#   * MANIFEST.txt     what was saved and how to restore it
#
# It only READS the project and writes inside backups/. It deletes nothing
# (old backups are kept), resets nothing and never prints secrets. The Docker
# honeypot logs are first exported into logs/ (when Docker is available) so the
# backup also contains the latest Cowrie and HTTP events.
#
# Usage (Laptop 1, project folder):
#   ./scripts/backup_project.sh               export logs, then back up
#   ./scripts/backup_project.sh --no-export   back up what is on disk now
set -uo pipefail
source "$(dirname "$0")/common.sh"
cd "$PROJECT_ROOT"
PY="$(python_bin)"
EXPORT=1
case "${1:-}" in
    --no-export) EXPORT=0 ;;
    -h|--help) sed -n '2,24p' "$0"; exit 0 ;;
    "") ;;
    *) fail "Unknown option: $1" ;;
esac

STAMP="$(date +%Y%m%d_%H%M%S)"
DEST="backups/full_$STAMP"
DB="${CYBERTRAP_DB:-database/cybertrap.db}"
mkdir -p "$DEST" || fail "Cannot create $DEST"

if [ "$EXPORT" = 1 ]; then
    info "Exporting the honeypot logs into logs/ first (nothing is deleted)"
    ./scripts/export_logs.sh >/dev/null 2>&1 || warn "Log export skipped (Docker not available or containers stopped); logs/ is backed up as it is."
fi

if [ -f "$DB" ]; then
    info "Copying the database with the SQLite backup API: $DB"
    "$PY" - "$DB" "$DEST/cybertrap.db" <<'PYEOF' || fail "Database copy failed; nothing else was changed."
import sqlite3, sys
src = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)
dst = sqlite3.connect(sys.argv[2])
with dst:
    src.backup(dst)
ok = dst.execute("PRAGMA integrity_check").fetchone()[0]
counts = {t: dst.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
          for (t,) in dst.execute("SELECT name FROM sqlite_master WHERE type='table' AND name IN "
                                  "('events','sessions','http_sessions','deception_events','notifications')")}
src.close(); dst.close()
print(f"    integrity_check: {ok}; rows: " + ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))
sys.exit(0 if ok == "ok" else 1)
PYEOF
else
    warn "No database at $DB yet (nothing to copy)."
fi

info "Archiving the project (skipping venv, node_modules, dist, backups, caches)"
tar --exclude='./venv' --exclude='./frontend/node_modules' --exclude='./frontend/dist' \
    --exclude='./backups' --exclude='*/__pycache__' --exclude='./frontend/test-results' \
    -czf "$DEST/project.tar.gz" -C "$PROJECT_ROOT" . 2>"$DEST/tar.err" \
    || { cat "$DEST/tar.err" >&2; fail "Archive failed (see $DEST/tar.err)"; }
rm -f "$DEST/tar.err"

( cd "$DEST" && sha256sum ./*.tar.gz ./*.db 2>/dev/null > SHA256SUMS )
SIZE_TAR="$(du -h "$DEST/project.tar.gz" | cut -f1)"
SIZE_DB="$( [ -f "$DEST/cybertrap.db" ] && du -h "$DEST/cybertrap.db" | cut -f1 || echo none)"
FILES="$(tar -tzf "$DEST/project.tar.gz" | wc -l)"
cat > "$DEST/MANIFEST.txt" <<EOF
CyberTrap backup $STAMP
project.tar.gz  $SIZE_TAR  ($FILES entries; venv, node_modules, dist, backups and caches excluded)
cybertrap.db    $SIZE_DB   (consistent SQLite copy)

Restore the previous version (Laptop 1, with the live pipeline, Flask and Vite stopped):
  cd ~/Downloads/CyberT
  mv CyberTrap CyberTrap_after_update            # keep the updated copy, delete nothing
  mkdir CyberTrap && tar -xzf CyberTrap_after_update/$DEST/project.tar.gz -C CyberTrap
  cp CyberTrap_after_update/$DEST/cybertrap.db CyberTrap/database/cybertrap.db
  cp -a CyberTrap_after_update/venv CyberTrap/ 2>/dev/null; cp -a CyberTrap_after_update/frontend/node_modules CyberTrap/frontend/ 2>/dev/null
Check: sha256sum -c SHA256SUMS (inside this folder)
EOF

[ "$(stat -c %s "$DEST/project.tar.gz")" -gt 10240 ] || fail "Archive is unexpectedly small; check $DEST"
ok "Backup complete: $DEST  (project $SIZE_TAR, database $SIZE_DB, $FILES archive entries)"
info "Verify: (cd $DEST && sha256sum -c SHA256SUMS)    Restore steps: $DEST/MANIFEST.txt"
