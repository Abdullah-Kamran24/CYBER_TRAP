#!/usr/bin/env python3
"""
Merge newly exported JSON-lines logs into a project log file.

* Keeps every existing line, appends only lines not already present.
* Skips lines that are not valid JSON objects (for example a partially
  written last line) and reports how many were skipped.
* Writes atomically (temporary file + rename) with owner-only permissions.

Usage: python3 scripts/merge_logs.py NEW_EXPORT TARGET
"""

import json
import os
import sys
import tempfile
from pathlib import Path


def valid_lines(path):
    good, bad = [], 0
    if not path.exists():
        return good, bad
    with path.open(encoding="utf-8", errors="replace") as handle:
        for raw in handle:
            line = raw.strip()
            if not line:
                continue
            try:
                if not isinstance(json.loads(line), dict):
                    raise ValueError
            except ValueError:
                bad += 1
                continue
            good.append(line)
    return good, bad


def merge(source, target):
    existing, _ = valid_lines(target)
    incoming, skipped = valid_lines(source)

    seen = set(existing)
    added = []
    for line in incoming:
        if line not in seen:
            seen.add(line)
            added.append(line)

    if not added and target.exists():
        # Nothing new: leave the file untouched so live collection can keep
        # reading it from its saved position.
        print(f"    {target.name}: 0 new lines, {len(existing)} total, {skipped} invalid skipped")
        return 0

    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".merge-", dir=target.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            for line in existing + added:
                handle.write(line + "\n")
        os.chmod(tmp_name, 0o600)
        os.replace(tmp_name, target)
    except BaseException:
        Path(tmp_name).unlink(missing_ok=True)
        raise

    print(f"    {target.name}: {len(added)} new lines, {len(existing) + len(added)} total, {skipped} invalid skipped")
    return len(added)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("Usage: merge_logs.py NEW_EXPORT TARGET")
    merge(Path(sys.argv[1]), Path(sys.argv[2]))
