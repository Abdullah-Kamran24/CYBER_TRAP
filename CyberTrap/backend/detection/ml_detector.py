"""
Phase 3 - Isolation Forest anomaly detection and combined risk.

* Scores every SSH behaviour profile with the locally trained model.
* Explains each result by listing the features that differ most from the
  training baseline (the median values learned during training).
* Combines the rule score with ML points (risk_config "ml_anomaly" when the
  model flags the session) and writes combined_risk with reasons and evidence.
  An anomaly flag alone can never make a session Critical.

The bundled model is trained on SYNTHETIC data. Its evaluation describes
behaviour on that dataset only, not real-world detection accuracy.

Usage:
    python3 -m backend.detection.ml_detector          score sessions
    python3 -m backend.detection.ml_detector --check  exit 0 if the model is usable
"""

import json
import sys
import warnings
from datetime import datetime, timezone
from pathlib import Path

from backend.database import ensure_column, get_connection, table_exists
from backend.detection.risk_config import CRITICAL_MIN, weight
from backend.detection.rule_engine import get_risk_level

ROOT = Path(__file__).resolve().parents[2]
MODEL = ROOT / "ml" / "saved_model" / "isolation_forest.joblib"
# Points for an anomaly flag (risk_config "ml_anomaly"). An anomaly is an
# unusual-behaviour signal, not a confirmed attack.
ML_POINTS = weight("ml_anomaly")
# Lowest Critical score (risk_config thresholds).
CRITICAL_SCORE = CRITICAL_MIN


def load_bundle():
    """Return (bundle, problem). problem is None when the model is usable."""
    if not MODEL.exists():
        return None, f"Model file missing: {MODEL}. Run: python3 ml/train_model.py"
    try:
        import joblib
        import sklearn

        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            bundle = joblib.load(MODEL)
    except Exception as error:  # corrupted file or incompatible pickle
        return None, f"Model could not be loaded ({error}). Run: python3 ml/train_model.py"

    if bundle.get("sklearn_version") != sklearn.__version__:
        return None, (
            f"Model built with scikit-learn {bundle.get('sklearn_version')}, installed {sklearn.__version__}. "
            "Run: python3 ml/train_model.py"
        )
    return bundle, None


def baseline_medians(bundle):
    """Training medians stored in the pipeline's SimpleImputer, if available."""
    model = bundle["model"]
    try:
        imputer = model.steps[0][1]
        return dict(zip(bundle["features"], [float(v) for v in imputer.statistics_]))
    except (AttributeError, IndexError, TypeError, ValueError):
        return {}


def explain(features, medians, unusual):
    """Human-readable list of the features furthest from the baseline."""
    deviations = []
    for name, median in medians.items():
        value = features.get(name)
        if value is None:
            continue
        scale = max(abs(median), 1.0)
        deviations.append((abs(float(value) - median) / scale, name, value, median))
    deviations.sort(reverse=True)
    top = [
        f"{name.replace('_', ' ')} = {round(float(value), 2)} (baseline median {round(median, 2)})"
        for score, name, value, median in deviations[:3]
        if score > 0.25
    ]
    prefix = (
        "Session differs from the synthetic training baseline."
        if unusual
        else "Session falls within the synthetic training baseline."
    )
    return prefix, top


def check():
    bundle, problem = load_bundle()
    if problem:
        print("[CHECK]", problem)
        return 1
    print(f"[CHECK] Model {bundle.get('version')} ({bundle.get('origin', 'unknown')} data) is usable.")
    return 0


def analyze():
    bundle, problem = load_bundle()
    if problem:
        print("[WARN]", problem)
        print("[WARN] ML scoring skipped; combined risk will use rule scores only.")

    conn = get_connection()
    try:
        with conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS ml_results (
                    session_id TEXT PRIMARY KEY REFERENCES sessions(session_id),
                    model_version TEXT,
                    decision_score REAL,
                    is_anomaly INTEGER,
                    explanation TEXT,
                    updated_at TEXT
                );

                CREATE TABLE IF NOT EXISTS combined_risk (
                    session_id TEXT PRIMARY KEY REFERENCES sessions(session_id),
                    rule_score INTEGER,
                    ml_points INTEGER,
                    risk_score INTEGER,
                    risk_level TEXT,
                    reasons TEXT,
                    updated_at TEXT
                );
            """)
            ensure_column(conn, "ml_results", "top_features", "TEXT")
            ensure_column(conn, "ml_results", "data_origin", "TEXT")
            ensure_column(conn, "combined_risk", "evidence", "TEXT")

            # Rebuild from scratch inside one transaction so ml_results and
            # combined_risk always describe THIS run only. Without a usable
            # model, or for sessions that cannot be scored, no ML row remains,
            # so old anomaly flags can never be shown as current results.
            stale = conn.execute("DELETE FROM ml_results").rowcount
            conn.execute("DELETE FROM combined_risk")

            if not table_exists(conn, "risk_assessments"):
                print("[WARN] No rule-based assessments yet. Run the rule engine first.")
                print(f"[INFO] Cleared {stale} previous ML results.")
                return 0

            profile_join = (
                "LEFT JOIN behavior_profiles b USING (session_id)"
                if table_exists(conn, "behavior_profiles")
                else "LEFT JOIN (SELECT NULL AS session_id, NULL AS feature_vector) b USING (session_id)"
            )
            rows = conn.execute(f"""
                SELECT r.session_id, b.feature_vector, r.risk_score, r.explanation, r.evidence
                FROM risk_assessments r
                {profile_join}
            """).fetchall()

            medians = baseline_medians(bundle) if bundle else {}
            origin = bundle.get("origin", "synthetic") if bundle else "synthetic"
            scored = incomplete = failed = 0

            for row in rows:
                stamp = datetime.now(timezone.utc).isoformat()
                rule = int(row["risk_score"] or 0)
                reasons = [r for r in json.loads(row["explanation"] or "[]") if not r.startswith("Rule points totalled")]
                evidence = json.loads(row["evidence"] or "[]")
                points = None
                decision = None
                unusual = 0

                try:
                    features = json.loads(row["feature_vector"]) if row["feature_vector"] else {}
                except ValueError:
                    features = {}
                usable = bool(bundle) and isinstance(features, dict) and all(
                    name in features for name in bundle["features"]
                )
                if bundle and not usable:
                    incomplete += 1
                if usable:
                    try:
                        import pandas as pd

                        frame = pd.DataFrame([{name: features[name] for name in bundle["features"]}], dtype=float)
                        decision = float(bundle["model"].decision_function(frame)[0])
                    except Exception as error:  # one bad profile must not stop the run
                        print(f"[WARN] {row['session_id']}: ML scoring failed ({error}); using rule score only.")
                        failed += 1
                        usable = False
                if usable:
                    unusual = int(decision < 0)
                    summary, top = explain(features, medians, unusual)
                    explanation = summary + (" Largest differences: " + "; ".join(top) + "." if top else "")
                    conn.execute(
                        """
                        INSERT OR REPLACE INTO ml_results
                            (session_id, model_version, decision_score, is_anomaly, explanation, updated_at, top_features, data_origin)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (row["session_id"], bundle["version"], decision, unusual, explanation, stamp, json.dumps(top), origin),
                    )
                    points = ML_POINTS * unusual
                    scored += 1
                    if unusual:
                        reasons.append(f"ML anomaly flag ({origin} baseline): +{ML_POINTS}")
                        evidence.append({
                            "rule": "ml_anomaly",
                            "title": f"Isolation Forest anomaly ({origin} training data)",
                            "points": ML_POINTS,
                            "evidence": [f"Decision score {decision:+.4f} (below 0 is unusual)"] + top,
                        })

                total = rule + (points or 0)
                score = min(100, total)
                if total > 100:
                    reasons.append(f"Rule and ML points totalled {total}; score capped at 100")
                if points and rule < CRITICAL_SCORE <= score:
                    # Evidence rule: an ML anomaly flag alone never makes a session Critical.
                    score = CRITICAL_SCORE - 1
                    reasons.append(
                        f"ML anomaly flag cannot be the deciding factor for Critical; score held at {score} (High) "
                        f"because rule evidence alone scored {rule}"
                    )

                conn.execute(
                    """
                    INSERT OR REPLACE INTO combined_risk
                        (session_id, rule_score, ml_points, risk_score, risk_level, reasons, updated_at, evidence)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (row["session_id"], rule, points, score, get_risk_level(score), json.dumps(reasons), stamp, json.dumps(evidence)),
                )
                label = "no ML result" if decision is None else f"decision {decision:+.4f} {'ANOMALY' if unusual else 'normal'}"
                print(f"{row['session_id']}  {label}  combined risk {score} {get_risk_level(score)}")

            print(f"\nCombined risk written for {len(rows)} sessions; ML scored {scored}"
                  + (f" (model {bundle['version']}, {origin} training data)." if bundle else "."))
            print(f"Previous ML results replaced: {stale}; not scored: {incomplete} incomplete feature vectors, "
                  f"{failed} scoring errors" + ("" if bundle else ", model unavailable") + ".")
    finally:
        conn.close()
    return 0


if __name__ == "__main__":
    sys.exit(check() if "--check" in sys.argv else analyze())
