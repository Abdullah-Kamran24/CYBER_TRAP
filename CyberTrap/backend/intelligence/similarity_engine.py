
import math

from difflib import SequenceMatcher


FEATURE_SCALES = {

    "total_events": 20,
    "failed_logins": 10,
    "successful_logins": 2,
    "unique_usernames": 5,
    "command_count": 10,
    "unique_commands": 10,
    "duration_seconds": 60,
    "stage_count": 10,
    "average_command_interval": 10
}


def numerical_similarity(a, b):

    vector_a = []
    vector_b = []

    for key, scale in FEATURE_SCALES.items():

        if a.get(key) is None or b.get(key) is None:
            continue

        vector_a.append(
            math.log1p(a[key] / scale)
        )

        vector_b.append(
            math.log1p(b[key] / scale)
        )

    if not vector_a:
        return None

    dot = sum(
        x * y for x, y in zip(vector_a, vector_b)
    )

    norm_a = math.sqrt(
        sum(x * x for x in vector_a)
    )

    norm_b = math.sqrt(
        sum(x * x for x in vector_b)
    )

    if not norm_a or not norm_b:
        return None

    cosine = dot / (norm_a * norm_b)

    magnitude = min(
        norm_a, norm_b
    ) / max(norm_a, norm_b)

    return min(
        1.0,
        max(0.0, cosine * magnitude)
    )


def jaccard_similarity(a, b):

    a = set(a)
    b = set(b)

    if not a and not b:
        return None

    return len(a & b) / len(a | b)


def sequence_similarity(a, b):

    if not a and not b:
        return None

    forward = SequenceMatcher(
        None, a, b, autojunk=False
    ).ratio()

    reverse = SequenceMatcher(
        None, b, a, autojunk=False
    ).ratio()

    return (forward + reverse) / 2


def get_similarity_level(score):

    if score is None:
        return "Insufficient evidence"

    if score >= 85:
        return "Very similar"

    if score >= 70:
        return "Similar"

    if score >= 50:
        return "Moderate similarity"

    return "Low similarity"


def compare_profiles(a, b):

    numerical = numerical_similarity(

        a["feature_vector"],
        b["feature_vector"]
    )

    commands = sequence_similarity(

        a["command_sequence"],
        b["command_sequence"]
    )

    usernames = jaccard_similarity(

        a["username_set"],
        b["username_set"]
    )

    activities = sequence_similarity(

        a["activity_sequence"],
        b["activity_sequence"]
    )

    components = [

        (numerical, 0.40),

        (commands, 0.30),

        (activities, 0.20),

        (usernames, 0.10)
    ]

    available = [
        (value, weight)
        for value, weight in components
        if value is not None
    ]

    sufficient = all(

        profile["feature_vector"]["command_count"] >= 2

        or

        profile["feature_vector"]["failed_logins"] >= 3

        for profile in (a, b)
    )

    score = None

    if sufficient and available:

        weighted_sum = sum(

            value * weight

            for value, weight in available
        )

        total_weight = sum(
            weight for _, weight in available
        )

        score = round(

            weighted_sum / total_weight * 100,

            2
        )

    def percentage(value):

        if value is None:
            return None

        return round(value * 100, 2)

    return {

        "similarity_score": score,

        "numerical_similarity": percentage(numerical),

        "command_similarity": percentage(commands),

        "username_similarity": percentage(usernames),

        "activity_similarity": percentage(activities),

        "similarity_level": get_similarity_level(score)
    }
