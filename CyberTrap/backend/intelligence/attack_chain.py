
import json

from datetime import datetime, timezone

from backend.database import get_connection

from backend.intelligence.attack_classifier import (
    classify_event
)

from backend.intelligence.setup_attack_chain import (
    setup_attack_chain
)


def parse_time(value):

    result = datetime.fromisoformat(
        value.replace("Z", "+00:00")
    )

    if result.tzinfo is None:
        result = result.replace(tzinfo=timezone.utc)

    return result.astimezone(timezone.utc)


def build_attack_chain(conn, session):

    session_id = session["session_id"]

    events = conn.execute("""
        SELECT *
        FROM events
        WHERE session_id = ?
    """, (session_id,)).fetchall()

    if not events:
        return None

    events = sorted(
        events,
        key=lambda event: (
            parse_time(event["timestamp"]),
            event["id"]
        )
    )

    start_time = parse_time(events[0]["timestamp"])

    end_time = parse_time(events[-1]["timestamp"])

    duration = (
        end_time - start_time
    ).total_seconds()

    failed_logins = sum(
        event["event_type"] == "cowrie.login.failed"
        for event in events
    )

    successful_logins = sum(
        event["event_type"] == "cowrie.login.success"
        for event in events
    )

    command_count = sum(
        event["event_type"] == "cowrie.command.input"
        for event in events
    )

    usernames = {
        event["username"]
        for event in events
        if event["username"]
        and event["event_type"] in {
            "cowrie.login.failed",
            "cowrie.login.success"
        }
    }

    closed = any(
        event["event_type"] == "cowrie.session.closed"
        for event in events
    )

    status = "Closed" if closed else "Closure not observed"

    stages = []
    timeline = []

    for number, event in enumerate(events, start=1):

        stage, description = classify_event(event)

        if stage not in stages:
            stages.append(stage)

        timeline.append({

            "event_id": event["id"],

            "sequence_number": number,

            "event_time": parse_time(
                event["timestamp"]
            ).isoformat(),

            "stage": stage,

            "description": description,

            "elapsed_seconds": round(
                (
                    parse_time(event["timestamp"])
                    - start_time
                ).total_seconds(),
                3
            )
        })

    summary = (
        f"Observed session contained {len(events)} events "
        f"over {duration:.2f} seconds. "
        f"Recorded {failed_logins} failed logins, "
        f"{successful_logins} accepted decoy logins, "
        f"{len(usernames)} unique usernames and "
        f"{command_count} command events. "
        f"Identified {len(stages)} activity categories: "
        f"{' -> '.join(stages)}."
    )

    return {

        "session_id": session_id,

        "start_time": start_time.isoformat(),

        "end_time": end_time.isoformat(),

        "duration_seconds": round(duration, 3),

        "total_events": len(events),

        "failed_logins": failed_logins,

        "successful_logins": successful_logins,

        "command_count": command_count,

        "unique_usernames": len(usernames),

        "stage_count": len(stages),

        "stages": stages,

        "summary": summary,

        "session_status": status,

        "updated_at": datetime.now(
            timezone.utc
        ).isoformat(),

        "timeline": timeline
    }


def save_attack_chain(conn, chain):

    record = {
        key: value
        for key, value in chain.items()
        if key != "timeline"
    }

    record["stages"] = json.dumps(
        record["stages"]
    )

    columns = list(record.keys())

    placeholders = ", ".join(
        "?" for _ in columns
    )

    updates = ", ".join(

        f"{column} = excluded.{column}"

        for column in columns

        if column != "session_id"
    )

    query = f"""
        INSERT INTO attack_chains
        ({", ".join(columns)})

        VALUES ({placeholders})

        ON CONFLICT(session_id)
        DO UPDATE SET {updates}
    """

    conn.execute(
        query,
        list(record.values())
    )

    conn.execute("""
        DELETE FROM attack_chain_events
        WHERE session_id = ?
    """, (chain["session_id"],))

    for event in chain["timeline"]:

        conn.execute("""

            INSERT INTO attack_chain_events (

                session_id,
                event_id,
                sequence_number,
                event_time,
                stage,
                description

            )

            VALUES (?, ?, ?, ?, ?, ?)

        """, (

            chain["session_id"],

            event["event_id"],

            event["sequence_number"],

            event["event_time"],

            event["stage"],

            event["description"]
        ))


def reconstruct_all_sessions():

    setup_attack_chain()

    conn = get_connection()

    processed = 0

    try:

        sessions = conn.execute("""
            SELECT *
            FROM sessions
            ORDER BY first_seen
        """).fetchall()

        with conn:

            for session in sessions:

                chain = build_attack_chain(
                    conn,
                    session
                )

                if chain is None:
                    continue

                save_attack_chain(conn, chain)

                print("=" * 55)

                print(json.dumps(
                    chain,
                    indent=4,
                    ensure_ascii=True
                ))

                processed += 1

        print("\nAttack chain reconstruction completed.")

        print("Processed sessions:", processed)

    finally:

        conn.close()


if __name__ == "__main__":

    reconstruct_all_sessions()
