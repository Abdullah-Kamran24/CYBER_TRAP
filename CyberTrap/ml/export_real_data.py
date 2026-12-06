
import sqlite3
import json
import pandas as pd

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

database = ROOT / "database/cybertrap.db"

conn = sqlite3.connect(database)
conn.row_factory = sqlite3.Row

rows = conn.execute("""
    SELECT session_id, feature_vector
    FROM behavior_profiles
""").fetchall()

records = []

for row in rows:

    features = json.loads(
        row["feature_vector"]
    )

    records.append({

        "session_id": row["session_id"],

        **features,

        "label": None,

        "scenario": None,

        "origin": "controlled_lab"
    })

conn.close()

data = pd.DataFrame(records)

output = ROOT / "ml/training_data/real_sessions.csv"

output.parent.mkdir(
    parents=True,
    exist_ok=True
)

data.to_csv(output, index=False)

print("Exported sessions:", len(data))
print("Dataset:", output)
