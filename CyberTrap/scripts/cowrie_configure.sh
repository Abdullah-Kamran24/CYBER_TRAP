#!/usr/bin/env bash
# Configure the Cowrie SSH honeypot: authentication (userdb.txt) and the three
# SSH decoy files in /root of Cowrie's FAKE filesystem.
#
#   /root/admin_passwords.txt   /root/database_backup.sql   /root/config.txt
#
# How it works (the Cowrie image has no sh/find, so nothing runs inside it):
#   1. copies Cowrie's current userdb, fs.pickle out of the container into
#      backups/cowrie_config_<timestamp>/ (never overwritten)
#   2. adds the decoy entries to a COPY of fs.pickle (scripts/cowrie_fs.py)
#   3. copies userdb.txt, the edited fs.pickle and the honeyfs file contents
#      (honeypot/cowrie/) into the container with `docker cp`
#   4. restarts the Cowrie container (the container itself is kept)
#
# Nothing on the Ubuntu host is exposed: the files live only inside Cowrie's
# emulated filesystem, and Cowrie never runs attacker commands on the host.
#
# Usage:
#   ./scripts/cowrie_configure.sh            apply (asks for confirmation)
#   ./scripts/cowrie_configure.sh --yes      apply without asking
#   ./scripts/cowrie_configure.sh --dry-run  show what would change
#   ./scripts/cowrie_configure.sh --show     print the userdb Cowrie uses now
#
# Re-run after the Cowrie container is recreated (lab_setup.sh does this
# automatically when it creates the container).
set -euo pipefail
source "$(dirname "$0")/common.sh"
cd "$PROJECT_ROOT"
PY="$(python_bin)"

MODE="${1:-}"
SRC="honeypot/cowrie"
DECOYS=(admin_passwords.txt:600 database_backup.sql:644 config.txt:644)
BASE_CANDIDATES=(${COWRIE_BASE:-} /cowrie/cowrie-git /home/cowrie/cowrie)
PICKLE_CANDIDATES=(src/cowrie/data/fs.pickle share/cowrie/fs.pickle)

container_exists "$COWRIE_CONTAINER" || fail "$COWRIE_CONTAINER not found. Run ./scripts/lab_setup.sh first."

copy_out() { $DOCKER cp "$COWRIE_CONTAINER:$1" - 2>/dev/null | tar -x -O 2>/dev/null; }
exists_in() { $DOCKER cp "$COWRIE_CONTAINER:$1" - >/dev/null 2>&1; }

BASE=""
for candidate in "${BASE_CANDIDATES[@]}"; do
    [ -n "$candidate" ] || continue
    if exists_in "$candidate/etc"; then BASE="$candidate"; break; fi
done
[ -n "$BASE" ] || fail "Cowrie installation not found in $COWRIE_CONTAINER (tried ${BASE_CANDIDATES[*]}). Set COWRIE_BASE."

PICKLE=""
for candidate in "${PICKLE_CANDIDATES[@]}"; do
    if exists_in "$BASE/$candidate"; then PICKLE="$BASE/$candidate"; break; fi
done
[ -n "$PICKLE" ] || fail "fs.pickle not found under $BASE (tried ${PICKLE_CANDIDATES[*]})."

if exists_in "$BASE/etc/userdb.txt"; then ACTIVE_USERDB="$BASE/etc/userdb.txt"; else ACTIVE_USERDB="$BASE/etc/userdb.example"; fi

if [ "$MODE" = "--show" ]; then
    info "Cowrie uses $ACTIVE_USERDB (userdb.txt overrides userdb.example):"
    copy_out "$ACTIVE_USERDB" | sed 's/^/    /'
    exit 0
fi

info "Cowrie base: $BASE"
info "Fake filesystem: $PICKLE"
info "Authentication file in use now: $ACTIVE_USERDB"
info "Will install: $BASE/etc/userdb.txt (demo credentials root / Corvane@2026, backup / backup2026)"
for item in "${DECOYS[@]}"; do info "Will add decoy: /root/${item%%:*} (contents from $SRC/honeyfs/root/)"; done

if [ "$MODE" = "--dry-run" ]; then
    ok "Dry run: nothing changed."
    exit 0
fi
if [ "$MODE" != "--yes" ]; then
    read -r -p "Apply this Cowrie configuration and restart $COWRIE_CONTAINER? [y/N] " answer
    [ "${answer,,}" = "y" ] || { info "Cancelled."; exit 0; }
fi

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
BACKUP="backups/cowrie_config_$STAMP"
mkdir -p "$BACKUP"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

copy_out "$PICKLE" > "$BACKUP/fs.pickle" || fail "Could not copy $PICKLE out of the container."
copy_out "$ACTIVE_USERDB" > "$BACKUP/$(basename "$ACTIVE_USERDB")" || true
printf 'container=%s\nbase=%s\npickle=%s\nuserdb=%s\n' "$COWRIE_CONTAINER" "$BASE" "$PICKLE" "$ACTIVE_USERDB" > "$BACKUP/SOURCE.txt"
ok "Backup written to $BACKUP"

args=()
for item in "${DECOYS[@]}"; do
    name="${item%%:*}"; mode="${item##*:}"
    [ -f "$SRC/honeyfs/root/$name" ] || fail "Missing $SRC/honeyfs/root/$name"
    args+=(--file "$name=$SRC/honeyfs/root/$name:$mode")
done
"$PY" scripts/cowrie_fs.py --in "$BACKUP/fs.pickle" --out "$TMP/fs.pickle" --dir /root "${args[@]}"

install_file() {  # local_path container_path
    cp "$1" "$TMP/upload" && chmod 0644 "$TMP/upload"
    $DOCKER cp "$TMP/upload" "$COWRIE_CONTAINER:$2"
}
install_file "$TMP/fs.pickle" "$PICKLE"
install_file "$SRC/userdb.txt" "$BASE/etc/userdb.txt"
# Copy the directory contents ("dir/.") so honeyfs/root is created if missing.
mkdir -p "$TMP/honeyfs_root"
for item in "${DECOYS[@]}"; do
    name="${item%%:*}"
    cp "$SRC/honeyfs/root/$name" "$TMP/honeyfs_root/$name" && chmod 0644 "$TMP/honeyfs_root/$name"
done
chmod 0755 "$TMP/honeyfs_root"
$DOCKER cp "$TMP/honeyfs_root/." "$COWRIE_CONTAINER:$BASE/honeyfs/root"
ok "Files copied into $COWRIE_CONTAINER"

$DOCKER restart "$COWRIE_CONTAINER" >/dev/null
ok "$COWRIE_CONTAINER restarted"
require_isolation "$COWRIE_CONTAINER"

cat <<EOF

Test from the approved attacker laptop (through the ingress gateway):
    ssh -p 2222 root@<LAN_IP>     wrong password -> fails (logged)
                                  Corvane@2026   -> simulated terminal
    whoami; pwd; ls; cat admin_passwords.txt; cat config.txt
Restore the previous Cowrie behaviour if needed (backup in $BACKUP):
    $DOCKER cp $BACKUP/fs.pickle $COWRIE_CONTAINER:$PICKLE
    $DOCKER cp $BACKUP/$(basename "$ACTIVE_USERDB") $COWRIE_CONTAINER:$BASE/etc/userdb.txt
    $DOCKER restart $COWRIE_CONTAINER
EOF
