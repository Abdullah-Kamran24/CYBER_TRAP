"""
Incremental, rotation-safe reading of JSON-lines log files.

The read position of each file is stored in the ingest_state table together
with a checksum of the bytes around that position, so live collection reads
only newly appended lines:

* the file still starts with the same bytes it had up to the saved offset
  (normal append, or merge_logs.py rewriting the file with new lines at the
  end)                                 -> continue from the saved offset
* the file shrank or its earlier content changed (rotation, truncation,
  a different log)                     -> read the whole file again
* an incomplete last line (writer still busy) is left for the next run

Re-reading is always safe because every importer de-duplicates by event key.
Temporary access errors (file missing, permission denied, file replaced while
reading) are reported and skipped; the position is then not advanced.
"""

import hashlib
import os
import sys
from datetime import datetime, timezone

from backend.database import get_columns, table_exists

WINDOW = 4096


def _checksum(handle, offset):
    """Hash of the first and the last WINDOW bytes before offset."""
    digest = hashlib.sha256()
    handle.seek(0)
    digest.update(handle.read(min(WINDOW, offset)))
    handle.seek(max(0, offset - WINDOW))
    digest.update(handle.read(min(WINDOW, offset)))
    return digest.hexdigest()


def _state(conn, path):
    if not table_exists(conn, "ingest_state") or "checksum" not in get_columns(conn, "ingest_state"):
        return None
    return conn.execute(
        "SELECT size, offset, checksum FROM ingest_state WHERE path = ?", (str(path),)
    ).fetchone()


def read_new_lines(conn, path, full=False):
    """
    Return (lines, position). Pass position to save_position() after the lines
    were stored (inside the same transaction). lines is empty if nothing new.
    """
    try:
        size = os.stat(path).st_size
        handle = open(path, "rb")
    except OSError as error:
        print(f"[WARN] Cannot read {path}: {error.strerror}", file=sys.stderr)
        return [], None

    try:
        with handle:
            start = 0
            saved = None if full else _state(conn, path)
            if saved and saved[1] and size >= saved[1] and _checksum(handle, saved[1]) == saved[2]:
                start = saved[1]
            if start >= size:
                return [], None
            handle.seek(start)
            data = handle.read(size - start)
            end = data.rfind(b"\n")
            if end < 0:
                return [], None  # only an incomplete line so far
            offset = start + end + 1
            checksum = _checksum(handle, offset)
    except OSError as error:
        print(f"[WARN] Cannot read {path}: {error.strerror}", file=sys.stderr)
        return [], None

    lines = data[: end + 1].decode("utf-8", errors="replace").splitlines()
    return lines, (str(path), size, offset, checksum)


def save_position(conn, position):
    if not position or not table_exists(conn, "ingest_state"):
        return
    path, size, offset, checksum = position
    conn.execute(
        """
        INSERT INTO ingest_state (path, size, offset, checksum, updated_at)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(path) DO UPDATE SET
            size = excluded.size, offset = excluded.offset,
            checksum = excluded.checksum, updated_at = excluded.updated_at
        """,
        (path, size, offset, checksum, datetime.now(timezone.utc).isoformat()),
    )
