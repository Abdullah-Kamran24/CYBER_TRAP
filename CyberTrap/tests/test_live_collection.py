"""
Migrations on an existing database and incremental (live) log collection.

Run from the project root:
    python3 -m unittest tests.test_live_collection -v
"""

import importlib
import json
import os
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"


class LiveCollectionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.logs = base / "logs"
        self.logs.mkdir()
        self.db = base / "cybertrap.db"
        self.env = mock.patch.dict(os.environ, {"CYBERTRAP_DB": str(self.db), "CYBERTRAP_LOG_DIR": str(self.logs)})
        self.env.start()
        import backend.database
        import backend.migrations
        import backend.collectors.collector
        self.database = importlib.reload(backend.database)
        self.migrations = importlib.reload(backend.migrations)
        self.collector = importlib.reload(backend.collectors.collector)

    def tearDown(self):
        self.env.stop()
        import backend.database
        import backend.migrations
        import backend.collectors.collector
        importlib.reload(backend.database)
        importlib.reload(backend.migrations)
        importlib.reload(backend.collectors.collector)
        self.tmp.cleanup()

    def count(self, sql):
        conn = sqlite3.connect(self.db)
        try:
            return conn.execute(sql).fetchone()[0]
        finally:
            conn.close()

    def collect(self, **kwargs):
        import contextlib
        import io
        with contextlib.redirect_stdout(io.StringIO()):
            return self.collector.collect_events(verbose=False, **kwargs)

    def test_migration_preserves_existing_records(self):
        # An "old" database: core tables with data, no migration table.
        conn = sqlite3.connect(self.db)
        conn.executescript("""
            CREATE TABLE sessions (session_id TEXT PRIMARY KEY, source_ip TEXT, service TEXT, first_seen TEXT, last_seen TEXT);
            CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, event_key TEXT UNIQUE NOT NULL, session_id TEXT NOT NULL,
                source_ip TEXT, event_type TEXT NOT NULL, username TEXT, command TEXT, client_version TEXT, timestamp TEXT);
            INSERT INTO sessions VALUES ('old1', '172.20.0.9', 'SSH', '2026-01-01T00:00:00+00:00', '2026-01-01T00:01:00+00:00');
            INSERT INTO events (event_key, session_id, event_type, timestamp) VALUES ('k1', 'old1', 'cowrie.session.connect', '2026-01-01T00:00:00+00:00');
        """)
        conn.commit()
        conn.close()
        import contextlib
        import io
        with contextlib.redirect_stdout(io.StringIO()):
            first = self.migrations.migrate()
            second = self.migrations.migrate()
        self.assertEqual(first, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10])
        self.assertEqual(second, [])
        self.assertEqual(self.count("SELECT COUNT(*) FROM sessions"), 1)
        self.assertEqual(self.count("SELECT COUNT(*) FROM events"), 1)
        conn = sqlite3.connect(self.db)
        columns = {r[1] for r in conn.execute("PRAGMA table_info(sessions)")}
        conn.close()
        self.assertTrue({"lab_attacker_id", "gateway_ip"} <= columns)
        self.assertEqual(self.count("SELECT COUNT(*) FROM sessions WHERE lab_attacker_id IS NULL"), 1)

    def test_incremental_reading_and_rotation(self):
        lines = (FIXTURES / "cowrie_sample.json").read_text().splitlines()
        log = self.logs / "cowrie.json"
        log.write_text("\n".join(lines[:20]) + "\n")
        self.assertEqual(self.collect()["imported"], 20)
        self.assertEqual(self.collect(), {"imported": 0, "duplicates": 0, "invalid": 0, "files": 1},
                         "nothing is re-read when the file did not change")

        # Append (as Cowrie does) plus an incomplete last line still being written.
        with log.open("a") as handle:
            handle.write("\n".join(lines[20:30]) + "\n" + lines[30][:25])
        self.assertEqual(self.collect()["imported"], 10)
        with log.open("a") as handle:
            handle.write(lines[30][25:] + "\n")
        self.assertEqual(self.collect()["imported"], 1, "the completed line is read on the next run")

        # merge_logs.py-style rewrite: same content, new inode, extra line at the end.
        tmp = self.logs / "tmp.json"
        tmp.write_text(log.read_text() + lines[31] + "\n")
        os.replace(tmp, log)
        result = self.collect()
        self.assertEqual((result["imported"], result["duplicates"]), (1, 0))

        # Rotation/truncation: a shorter, different file is read from the start without duplicates.
        log.write_text("\n".join(lines[:5]) + "\n")
        result = self.collect()
        self.assertEqual((result["imported"], result["duplicates"]), (0, 5))
        self.assertEqual(self.count("SELECT COUNT(*) FROM events"), 32)

    def test_missing_log_is_reported_not_fatal(self):
        from backend.collectors.log_reader import read_new_lines
        conn = sqlite3.connect(":memory:")
        self.assertEqual(read_new_lines(conn, self.logs / "absent.json"), ([], None))


if __name__ == "__main__":
    unittest.main()
