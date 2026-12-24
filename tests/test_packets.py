"""Invariants for the committed evidence packets and case summaries.

The central guarantee of this project is that the model (and a human
reviewer) sees evidence only: ground-truth labels and expected actions
live in evaluate.py, never inside packets/. These tests pin that
separation, the packet schemas produced by make_packets.py, and the
consistency between packets, the source CSV, and the summaries.
"""

import csv
import json
import sys
import unittest
from datetime import datetime
from pathlib import Path

PROJECT_FOLDER = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_FOLDER))

import evaluate  # noqa: E402  (stdlib-only; safe to import)

PACKETS_FOLDER = PROJECT_FOLDER / "packets"
DATA_PATH = PROJECT_FOLDER / "data" / "synthetic_ato_logins_10k.csv"

EXPECTED_CASES = set(evaluate.EXPECTED_ACTIONS)

# Keys/values that would leak the answer key into a packet.
FORBIDDEN_KEYS = {
    "label",
    "labels",
    "expected",
    "expected_action",
    "answer",
    "answer_key",
    "ground_truth",
    "is_fraud",
    "fraud",
    "ring_type",
    "recommended_action",
    "confidence",
    "likely_pattern",
}
FORBIDDEN_VALUES = {"loud", "quiet", "block_and_escalate", "step_up_verification"}

ENTITY_FIELDS = {"entity_type", "entity", "accounts", "logins", "failures", "mfa_flags"}
RING_SUMMARY_FIELDS = {
    "accounts",
    "logins",
    "failed_logins",
    "successful_logins",
    "sms_bypassed",
    "password_reset",
    "countries",
    "user_agents",
    "first_timestamp",
    "last_timestamp",
}
LOGIN_FIELDS = {
    "login_id",
    "account_id",
    "timestamp",
    "ip_address",
    "device_id",
    "country",
    "user_agent",
    "mfa_result",
}
OTHER_LOGINS_FIELDS = {"count", "countries", "user_agents", "devices"}
SHARED_SUMMARY_FIELDS = {
    "accounts",
    "logins",
    "failed_logins",
    "distinct_devices",
    "countries",
    "user_agents",
    "first_timestamp",
    "last_timestamp",
}


def load_packets():
    return {
        path.stem: json.loads(path.read_text(encoding="utf-8"))
        for path in sorted(PACKETS_FOLDER.glob("*.json"))
    }


def walk(node):
    """Yield every (key, value) pair in a nested dict/list structure."""
    if isinstance(node, dict):
        for key, value in node.items():
            yield key, value
            yield from walk(value)
    elif isinstance(node, list):
        for item in node:
            yield from walk(item)


class PacketLabelExclusionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.packets = load_packets()

    def test_exactly_the_eight_expected_packets_exist(self):
        self.assertEqual(set(self.packets), EXPECTED_CASES)

    def test_packets_contain_no_label_or_answer_key_fields(self):
        for name, packet in self.packets.items():
            for key, value in walk(packet):
                self.assertNotIn(
                    key.lower(),
                    FORBIDDEN_KEYS,
                    f"{name}.json leaks field {key!r}",
                )
                if isinstance(value, str):
                    self.assertNotIn(
                        value,
                        FORBIDDEN_VALUES,
                        f"{name}.json leaks label value {value!r}",
                    )

    def test_expected_actions_stay_out_of_packet_text(self):
        # Belt and braces: the raw JSON must not mention the expected
        # action for its own case (e.g. "ignore" for shared_ip_1 is a
        # common word, so only check the distinctive action labels).
        for name in self.packets:
            text = (PACKETS_FOLDER / f"{name}.json").read_text(encoding="utf-8")
            for action in ("block_and_escalate", "step_up_verification"):
                self.assertNotIn(action, text, f"{name}.json mentions {action}")


class PacketSchemaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.packets = load_packets()

    def test_ring_packet_schema(self):
        for name in ("ring_1", "ring_2"):
            packet = self.packets[name]
            self.assertEqual(set(packet), {"entities", "summary"})
            self.assertTrue(packet["entities"], f"{name} has no entities")
            for entity in packet["entities"]:
                self.assertEqual(set(entity), ENTITY_FIELDS)
                self.assertIn(entity["entity_type"], {"device", "ip"})
                self.assertLessEqual(entity["failures"], entity["logins"])
                self.assertLessEqual(entity["mfa_flags"], entity["logins"])
            self.assertEqual(set(packet["summary"]), RING_SUMMARY_FIELDS)

    def test_lone_packet_schema(self):
        for number in range(1, 6):
            packet = self.packets[f"lone_{number}"]
            self.assertEqual(set(packet), {"login", "other_logins"})
            self.assertEqual(set(packet["login"]), LOGIN_FIELDS)
            self.assertEqual(set(packet["other_logins"]), OTHER_LOGINS_FIELDS)

    def test_shared_ip_packet_schema(self):
        packet = self.packets["shared_ip_1"]
        self.assertEqual(set(packet), ENTITY_FIELDS | {"summary"})
        self.assertEqual(packet["entity_type"], "ip")
        self.assertEqual(set(packet["summary"]), SHARED_SUMMARY_FIELDS)

    def test_summary_arithmetic_and_timestamp_order(self):
        for name in ("ring_1", "ring_2"):
            summary = self.packets[name]["summary"]
            self.assertEqual(
                summary["failed_logins"] + summary["successful_logins"],
                summary["logins"],
                f"{name}: failed + successful != logins",
            )
            self.assertLessEqual(
                summary["sms_bypassed"] + summary["password_reset"],
                summary["logins"],
            )
        for name in ("ring_1", "ring_2", "shared_ip_1"):
            summary = self.packets[name]["summary"]
            first = datetime.fromisoformat(summary["first_timestamp"])
            last = datetime.fromisoformat(summary["last_timestamp"])
            self.assertLessEqual(first, last, f"{name}: timestamps out of order")
            self.assertEqual(summary["countries"], sorted(set(summary["countries"])))
            self.assertEqual(
                summary["user_agents"], sorted(set(summary["user_agents"]))
            )

    def test_shared_ip_top_level_matches_summary(self):
        packet = self.packets["shared_ip_1"]
        summary = packet["summary"]
        self.assertEqual(packet["accounts"], summary["accounts"])
        self.assertEqual(packet["logins"], summary["logins"])
        self.assertEqual(packet["failures"], summary["failed_logins"])


class PacketSourceDataTests(unittest.TestCase):
    """Recompute lone packets from the source CSV; they must match."""

    @classmethod
    def setUpClass(cls):
        cls.packets = load_packets()
        with DATA_PATH.open(encoding="utf-8", newline="") as data_file:
            cls.rows = list(csv.DictReader(data_file))

    def test_source_csv_has_no_label_column(self):
        self.assertTrue(self.rows)
        for column in self.rows[0]:
            self.assertNotIn(column.lower(), FORBIDDEN_KEYS)

    def test_lone_packets_match_source_rows(self):
        by_login_id = {row["login_id"]: row for row in self.rows}
        for number in range(1, 6):
            packet = self.packets[f"lone_{number}"]
            login = packet["login"]
            row = by_login_id[login["login_id"]]
            for field in LOGIN_FIELDS:
                self.assertEqual(
                    str(login[field]),
                    row[field],
                    f"lone_{number}: {field} differs from source CSV",
                )
            others = [
                other
                for other in self.rows
                if other["account_id"] == login["account_id"]
                and other["login_id"] != login["login_id"]
            ]
            self.assertEqual(packet["other_logins"]["count"], len(others))
            self.assertEqual(
                packet["other_logins"]["countries"],
                sorted({other["country"] for other in others}),
            )
            self.assertEqual(
                packet["other_logins"]["user_agents"],
                sorted({other["user_agent"] for other in others}),
            )
            self.assertEqual(
                packet["other_logins"]["devices"],
                len({other["device_id"] for other in others}),
            )


class SummaryConsistencyTests(unittest.TestCase):
    def read_summary(self, relative_path):
        path = PROJECT_FOLDER / relative_path
        with path.open(encoding="utf-8", newline="") as summary_file:
            return list(csv.DictReader(summary_file))

    def test_summaries_cover_each_case_once_with_valid_values(self):
        allowed_actions = {
            "ignore",
            "monitor",
            "step_up_verification",
            "block_and_escalate",
        }
        for relative_path in ("cases/summary.csv", "cases_v2/summary_v2.csv"):
            rows = self.read_summary(relative_path)
            self.assertEqual(
                {row["case_id"] for row in rows}, EXPECTED_CASES, relative_path
            )
            self.assertEqual(len(rows), len(EXPECTED_CASES), relative_path)
            for row in rows:
                self.assertIn(row["recommended_action"], allowed_actions)
                self.assertIn(row["confidence"], {"low", "medium", "high"})

    def test_case_notes_exist_for_every_packet(self):
        for folder, prefix in (("cases", "case_"), ("cases_v2", "case_")):
            for case in EXPECTED_CASES:
                path = PROJECT_FOLDER / folder / f"{prefix}{case}.json"
                self.assertTrue(path.exists(), f"missing {path}")
                note = json.loads(path.read_text(encoding="utf-8"))
                self.assertIn("recommended_action", note)

    def test_evaluation_results_match_summaries(self):
        v1_actions = evaluate.read_actions(evaluate.V1_SUMMARY_PATH)
        v2_actions = evaluate.read_actions(evaluate.V2_SUMMARY_PATH)
        with evaluate.RESULTS_PATH.open(encoding="utf-8", newline="") as results:
            rows = {row["case"]: row for row in csv.DictReader(results)}

        totals = {"v1_exact": 0, "v1_fraud": 0, "v2_exact": 0, "v2_fraud": 0}
        for case, expected in evaluate.EXPECTED_ACTIONS.items():
            row = rows[case]
            self.assertEqual(row["expected"], expected)
            self.assertEqual(row["v1_action"], v1_actions[case])
            self.assertEqual(row["v2_action"], v2_actions[case])
            expected_fraud = expected != "ignore"
            checks = {
                "v1_exact": v1_actions[case] == expected,
                "v1_fraud": (v1_actions[case] != "ignore") == expected_fraud,
                "v2_exact": v2_actions[case] == expected,
                "v2_fraud": (v2_actions[case] != "ignore") == expected_fraud,
            }
            for key, is_correct in checks.items():
                totals[key] += is_correct
                self.assertEqual(
                    row[f"{key}_mark"],
                    "correct" if is_correct else "wrong",
                    f"{case} {key} mark is stale; rerun evaluate.py",
                )
        total_row = rows["TOTAL"]
        case_count = len(evaluate.EXPECTED_ACTIONS)
        for key, total in totals.items():
            self.assertEqual(total_row[f"{key}_mark"], f"{total}/{case_count}")


if __name__ == "__main__":
    unittest.main()
