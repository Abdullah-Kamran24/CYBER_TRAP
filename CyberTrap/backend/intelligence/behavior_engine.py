
import json

from itertools import combinations
from datetime import datetime, timezone

from backend.database import get_connection

from backend.intelligence.setup_behavior import (
    setup_behavior
)

from backend.intelligence.setup_intelligence import (
    setup_intelligence
)

from backend.intelligence.feature_extractor import (
    extract_features
)

from backend.intelligence.similarity_engine import (
    compare_profiles
)


MAX_SESSIONS = 100


def save_profile(conn, profile):

    record = dict(profile)

    json_fields = [

        "feature_vector",

        "command_sequence",

        "username_set",

        "activity_sequence",

        "behavior_patterns"
    ]

    for field in json_fields:

        record[field] = json.dumps(record[field])

    columns = list(record)

    placeholders = ", ".join(
        "?" for _ in columns
    )

    updates = ", ".join(

        f"{column} = excluded.{column}"

        for column in columns

        if column != "session_id"
    )

    conn.execute(f"""

        INSERT INTO behavior_profiles

        ({", ".join(columns)})

        VALUES ({placeholders})

        ON CONFLICT(session_id)

        DO UPDATE SET {updates}

    """, list(record.values()))


def get_technical_fingerprint(conn, session_id):

    row = conn.execute("""

        SELECT fingerprint_id

        FROM device_fingerprints

        WHERE session_id = ?

    """, (session_id,)).fetchone()

    return row["fingerprint_id"] if row else None


def save_comparison(conn, a, b, result):

    session_a, session_b = sorted([

        a["session_id"],

        b["session_id"]
    ])

    fingerprint_a = get_technical_fingerprint(
        conn, session_a
    )

    fingerprint_b = get_technical_fingerprint(
        conn, session_b
    )

    technical_match = (

        int(fingerprint_a == fingerprint_b)

        if fingerprint_a and fingerprint_b

        else None
    )

    record = {

        "session_a": session_a,

        "session_b": session_b,

        **result,

        "technical_match": technical_match,

        "compared_at": datetime.now(
            timezone.utc
        ).isoformat()
    }

    columns = list(record)

    placeholders = ", ".join(
        "?" for _ in columns
    )

    updates = ", ".join(

        f"{column} = excluded.{column}"

        for column in columns

        if column not in {"session_a", "session_b"}
    )

    conn.execute(f"""

        INSERT INTO session_similarities

        ({", ".join(columns)})

        VALUES ({placeholders})

        ON CONFLICT(session_a, session_b)

        DO UPDATE SET {updates}

    """, list(record.values()))


def analyze_behavior():

    setup_intelligence()
    setup_behavior()

    conn = get_connection()

    profiles = []

    try:

        sessions = conn.execute("""

            SELECT session_id

            FROM attack_chains

            ORDER BY end_time DESC, session_id

            LIMIT ?

        """, (MAX_SESSIONS,)).fetchall()

        comparisons = 0
        related = 0

        with conn:

            conn.execute(
                "DELETE FROM session_similarities"
            )

            for session in sessions:

                profile = extract_features(

                    conn,

                    session["session_id"]
                )

                if profile is None:
                    continue

                save_profile(conn, profile)

                profiles.append(profile)

                print(
                    "[PROFILE]",
                    profile["session_id"]
                )

            for a, b in combinations(profiles, 2):

                result = compare_profiles(a, b)

                save_comparison(conn, a, b, result)

                comparisons += 1

                score = result["similarity_score"]

                if score is not None and score >= 70:

                    related += 1

                    print("=" * 45)

                    print("Session A:", a["session_id"])

                    print("Session B:", b["session_id"])

                    print("Similarity:", score, "%")

                    print(
                        "Classification:",
                        result["similarity_level"]
                    )

        print("\nBehavioral analysis completed.")

        print("Profiles generated:", len(profiles))

        print("Comparisons performed:", comparisons)

        print("Similar session pairs:", related)

    finally:

        conn.close()


if __name__ == "__main__":

    analyze_behavior()
