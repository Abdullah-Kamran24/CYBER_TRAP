"""
ML detector tests: no stale anomaly results may survive a run.

Covers the missing-model case, incomplete feature vectors and a model that
fails while scoring. Rule-based risk must keep working in every case.

Run from the project root:
    python3 -m unittest tests.test_ml_detector -v
"""

import contextlib
import io
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from backend.detection import ml_detector

FEATURES = ["command_count", "duration_seconds"]


class FakeModel:
    """Stands in for the Isolation Forest pipeline."""

    def __init__(self, score=-0.2, error=None):
        self.score = score
        self.error = error

    def decision_function(self, frame):
        if self.error:
            raise self.error
        return [self.score for _ in range(len(frame))]


def bundle(model):
    return {"model": model, "features": FEATURES, "version": "test-1", "origin": "synthetic"}


class MlDetectorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "cybertrap.db"
        conn = sqlite3.connect(self.db)
        conn.executescript("""
            CREATE TABLE sessions (session_id TEXT PRIMARY KEY);
            CREATE TABLE risk_assessments (
                session_id TEXT PRIMARY KEY, risk_score INTEGER, explanation TEXT, evidence TEXT
            );
            CREATE TABLE behavior_profiles (session_id TEXT PRIMARY KEY, feature_vector TEXT);
            CREATE TABLE ml_results (
                session_id TEXT PRIMARY KEY REFERENCES sessions(session_id),
                model_version TEXT, decision_score REAL, is_anomaly INTEGER,
                explanation TEXT, updated_at TEXT
            );
        """)
        for session_id, score, features in [
            ("complete", 40, {"command_count": 9, "duration_seconds": 120}),
            ("partial", 20, {"command_count": 3}),
            ("broken", 10, "not json"),
        ]:
            conn.execute("INSERT INTO sessions VALUES (?)", (session_id,))
            conn.execute(
                "INSERT INTO risk_assessments VALUES (?, ?, ?, ?)",
                (session_id, score, json.dumps([f"Rule points totalled {score}", "Suspicious command"]), "[]"),
            )
            vector = features if isinstance(features, str) else json.dumps(features)
            conn.execute("INSERT INTO behavior_profiles VALUES (?, ?)", (session_id, vector))
        # Old anomaly flags from an earlier run with a different model.
        for session_id in ("complete", "partial", "broken"):
            conn.execute(
                "INSERT INTO ml_results VALUES (?, 'old-model', -0.9, 1, 'stale', '2026-01-01T00:00:00+00:00')",
                (session_id,),
            )
        conn.commit()
        conn.close()

    def tearDown(self):
        self.tmp.cleanup()

    def connect(self):
        conn = sqlite3.connect(self.db)
        conn.row_factory = sqlite3.Row
        return conn

    def run_detector(self, loaded):
        with mock.patch.object(ml_detector, "get_connection", self.connect), \
                mock.patch.object(ml_detector, "load_bundle", return_value=loaded), \
                contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(ml_detector.analyze(), 0)
        conn = self.connect()
        try:
            ml = {r["session_id"]: dict(r) for r in conn.execute("SELECT * FROM ml_results")}
            combined = {r["session_id"]: dict(r) for r in conn.execute("SELECT * FROM combined_risk")}
        finally:
            conn.close()
        return ml, combined, output.getvalue()

    def test_missing_model_clears_stale_results_and_keeps_rule_risk(self):
        ml, combined, output = self.run_detector((None, "Model file missing: test"))
        self.assertEqual(ml, {}, "stale ML rows must be removed when no model is available")
        self.assertEqual(set(combined), {"complete", "partial", "broken"})
        for session_id, rule in [("complete", 40), ("partial", 20), ("broken", 10)]:
            self.assertEqual(combined[session_id]["rule_score"], rule)
            self.assertEqual(combined[session_id]["risk_score"], rule)
            self.assertIsNone(combined[session_id]["ml_points"])
            self.assertNotIn("ML anomaly", combined[session_id]["reasons"])
        self.assertIn("Previous ML results replaced: 3", output)
        self.assertIn("model unavailable", output)

    def test_incomplete_features_are_not_scored(self):
        ml, combined, output = self.run_detector((bundle(FakeModel(score=-0.2)), None))
        self.assertEqual(set(ml), {"complete"}, "only the complete feature vector may be scored")
        self.assertEqual(ml["complete"]["model_version"], "test-1")
        self.assertEqual(ml["complete"]["is_anomaly"], 1)
        self.assertEqual(ml["complete"]["data_origin"], "synthetic")
        self.assertIn("synthetic training baseline", ml["complete"]["explanation"])

        self.assertEqual(combined["complete"]["ml_points"], ml_detector.ML_POINTS)
        self.assertEqual(combined["complete"]["risk_score"], 40 + ml_detector.ML_POINTS)
        self.assertIn("synthetic baseline", combined["complete"]["reasons"])
        for session_id, rule in [("partial", 20), ("broken", 10)]:
            self.assertIsNone(combined[session_id]["ml_points"])
            self.assertEqual(combined[session_id]["risk_score"], rule)
        self.assertIn("not scored: 2 incomplete feature vectors", output)

    def test_scoring_error_falls_back_to_rule_score(self):
        ml, combined, output = self.run_detector((bundle(FakeModel(error=ValueError("bad input"))), None))
        self.assertEqual(ml, {})
        self.assertIsNone(combined["complete"]["ml_points"])
        self.assertEqual(combined["complete"]["risk_score"], 40)
        self.assertIn("ML scoring failed", output)
        self.assertIn("1 scoring errors", output)

    def test_normal_score_adds_no_points(self):
        ml, combined, _ = self.run_detector((bundle(FakeModel(score=0.3)), None))
        self.assertEqual(ml["complete"]["is_anomaly"], 0)
        self.assertEqual(combined["complete"]["ml_points"], 0)
        self.assertEqual(combined["complete"]["risk_score"], 40)

    def test_ml_flag_alone_never_makes_a_session_critical(self):
        conn = sqlite3.connect(self.db)
        # Rule evidence alone is High (65); the ML flag would push it over the Critical threshold.
        conn.execute("UPDATE risk_assessments SET risk_score = 65 WHERE session_id = 'complete'")
        conn.commit()
        conn.close()
        _, combined, _ = self.run_detector((bundle(FakeModel(score=-0.2)), None))
        self.assertEqual(combined["complete"]["ml_points"], ml_detector.ML_POINTS)
        self.assertGreaterEqual(65 + ml_detector.ML_POINTS, ml_detector.CRITICAL_SCORE)
        self.assertEqual(combined["complete"]["risk_score"], ml_detector.CRITICAL_SCORE - 1)
        self.assertEqual(combined["complete"]["risk_level"], "High")
        self.assertIn("cannot be the deciding factor for Critical", combined["complete"]["reasons"])

    def test_rule_critical_stays_critical_with_ml(self):
        conn = sqlite3.connect(self.db)
        conn.execute("UPDATE risk_assessments SET risk_score = 85 WHERE session_id = 'complete'")
        conn.commit()
        conn.close()
        _, combined, _ = self.run_detector((bundle(FakeModel(score=-0.2)), None))
        self.assertEqual(combined["complete"]["risk_score"], min(100, 85 + ml_detector.ML_POINTS))
        self.assertEqual(combined["complete"]["risk_level"], "Critical")

    def test_rerun_without_model_after_scoring_removes_results(self):
        self.run_detector((bundle(FakeModel(score=-0.2)), None))
        ml, combined, _ = self.run_detector((None, "Model could not be loaded"))
        self.assertEqual(ml, {})
        self.assertEqual(combined["complete"]["risk_score"], 40)


if __name__ == "__main__":
    unittest.main()
