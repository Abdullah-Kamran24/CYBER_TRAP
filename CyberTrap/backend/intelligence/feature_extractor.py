
import json
import hashlib
import shlex

from datetime import datetime, timezone

from backend.intelligence.attack_chain import parse_time
from backend.intelligence.attack_classifier import DISCOVERY_STAGES, classify_command
from backend.detection.rule_engine import repeated_failures


def normalize_command(command):

    if not command:
        return None

    try:
        parts = shlex.split(command)

        if not parts:
            return None

        return parts[0].rsplit("/", 1)[-1].lower()

    except ValueError:
        return None


def describe_patterns(events, features, commands, usernames):
    """Readable behaviour patterns observed in one session."""
    patterns = []
    failed = features["failed_logins"] or 0

    if repeated_failures(events):
        patterns.append(f"Rapid repeated login attempts ({failed} failures within a minute)")
    elif failed >= 2:
        patterns.append(f"Repeated login attempts ({failed} failures)")

    if len(usernames) >= 2:
        patterns.append(f"Multiple usernames tried: {', '.join(sorted(usernames))}")

    if features["successful_logins"]:
        patterns.append("Accepted decoy login")

    categories = {}
    for event in events:
        if event["command"]:
            category, _ = classify_command(event["command"])
            name = normalize_command(event["command"])
            if name:
                categories.setdefault(category, [])
                if name not in categories[category]:
                    categories[category].append(name)

    order = ("Identity discovery", "System discovery", "Network discovery", "Process discovery", "File discovery")
    discovery = [name for stage in order if stage in DISCOVERY_STAGES for name in categories.get(stage, [])]
    if discovery:
        patterns.append(f"Discovery commands: {', '.join(discovery)}")

    for category in ("Credential access", "Tool download", "Execution preparation",
                     "Persistence", "Defense evasion", "Privilege escalation"):
        if category in categories:
            patterns.append(f"{category}: {', '.join(categories[category])}")

    interval = features.get("average_command_interval")
    if interval is not None and len(commands) >= 3:
        speed = "automated pace" if interval < 1 else "interactive pace"
        patterns.append(f"Commands every {interval:.1f}s on average ({speed})")

    if not patterns:
        patterns.append("No notable behaviour beyond connection metadata")

    return patterns


def extract_features(conn, session_id):

    chain = conn.execute("""
        SELECT *
        FROM attack_chains
        WHERE session_id = ?
    """, (session_id,)).fetchone()

    if not chain:
        return None

    events = conn.execute("""
        SELECT *
        FROM events
        WHERE session_id = ?
    """, (session_id,)).fetchall()

    events = sorted(
        events,
        key=lambda event: (
            parse_time(event["timestamp"]),
            event["id"]
        )
    )

    commands = []
    command_times = []
    usernames = set()

    for event in events:

        event_type = event["event_type"]

        if event_type == "cowrie.command.input":

            command = normalize_command(
                event["command"]
            )

            if command:

                commands.append(command)

                command_times.append(
                    parse_time(event["timestamp"])
                )

        if event_type in {
            "cowrie.login.failed",
            "cowrie.login.success"
        }:

            if event["username"]:
                usernames.add(event["username"])

    intervals = [

        (
            command_times[i] - command_times[i-1]
        ).total_seconds()

        for i in range(1, len(command_times))
    ]

    average_interval = (

        sum(intervals) / len(intervals)

        if intervals else None
    )

    timeline = conn.execute("""
        SELECT stage
        FROM attack_chain_events
        WHERE session_id = ?
        ORDER BY sequence_number
    """, (session_id,)).fetchall()

    activities = [
        row["stage"]
        for row in timeline
    ]

    features = {

        "total_events": chain["total_events"],

        "failed_logins": chain["failed_logins"],

        "successful_logins": chain["successful_logins"],

        "unique_usernames": len(usernames),

        "command_count": chain["command_count"],

        "unique_commands": len(set(commands)),

        "duration_seconds": chain["duration_seconds"],

        "stage_count": chain["stage_count"],

        "average_command_interval": (
            round(average_interval, 3)
            if average_interval is not None
            else None
        )
    }

    patterns = describe_patterns(events, features, commands, usernames)

    signature_data = {

        "commands": commands,

        "activities": activities
    }

    has_behavior = bool(
        commands or usernames
    )

    signature = None

    if has_behavior:

        signature = "BH_" + hashlib.sha256(

            json.dumps(
                signature_data,
                sort_keys=True
            ).encode()

        ).hexdigest()

    return {

        "session_id": session_id,

        "feature_vector": features,

        "command_sequence": commands,

        "username_set": sorted(usernames),

        "activity_sequence": activities,

        "behavior_signature": signature,

        "behavior_patterns": patterns,

        "updated_at": datetime.now(
            timezone.utc
        ).isoformat()
    }
