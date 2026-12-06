
import unittest

from copy import deepcopy

from backend.intelligence.similarity_engine import (
    compare_profiles
)


def sample_profile():

    return {

        "feature_vector": {

            "total_events": 12,

            "failed_logins": 4,

            "successful_logins": 1,

            "unique_usernames": 2,

            "command_count": 4,

            "unique_commands": 4,

            "duration_seconds": 40,

            "stage_count": 5,

            "average_command_interval": 3
        },

        "command_sequence": [
            "whoami", "uname", "pwd", "ls"
        ],

        "username_set": [
            "admin", "root"
        ],

        "activity_sequence": [
            "Connection",
            "Authentication",
            "Identity discovery",
            "System discovery",
            "File discovery"
        ]
    }


class BehaviorTests(unittest.TestCase):

    def test_identical_profiles(self):

        a = sample_profile()
        b = deepcopy(a)

        result = compare_profiles(a, b)

        self.assertEqual(
            result["similarity_score"],
            100.0
        )

    def test_different_profiles(self):

        a = sample_profile()
        b = deepcopy(a)

        b["command_sequence"] = [
            "hostname", "uptime", "ps", "free"
        ]

        b["username_set"] = [
            "guest", "student"
        ]

        result = compare_profiles(a, b)

        self.assertLess(
            result["similarity_score"],
            100
        )

    def test_insufficient_evidence(self):

        a = sample_profile()
        b = deepcopy(a)

        b["feature_vector"]["command_count"] = 0
        b["feature_vector"]["failed_logins"] = 1

        result = compare_profiles(a, b)

        self.assertIsNone(
            result["similarity_score"]
        )


if __name__ == "__main__":

    unittest.main()
