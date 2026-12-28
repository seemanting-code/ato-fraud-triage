# Compare v1, v2 and the agentic run with the same expected actions
# and scoring as evaluate.py. Existing result files are read, not changed.
import csv
from pathlib import Path

from evaluate import EXPECTED_ACTIONS, read_actions

PROJECT_FOLDER = Path(__file__).resolve().parent


def score(actions):
    exact = sum(actions[c] == e for c, e in EXPECTED_ACTIONS.items())
    fraud = sum((actions[c] != "ignore") == (e != "ignore")
                for c, e in EXPECTED_ACTIONS.items())
    return exact, fraud


def main():
    versions = {
        "v1": read_actions(PROJECT_FOLDER / "cases" / "summary.csv"),
        "v2": read_actions(PROJECT_FOLDER / "cases_v2" / "summary_v2.csv"),
        "agent": read_actions(PROJECT_FOLDER / "cases_agent" / "summary_agent.csv"),
    }
    print("case | expected | v1 | v2 | agent")
    for case_id, expected in EXPECTED_ACTIONS.items():
        print(f"{case_id} | {expected} | {versions['v1'][case_id]} | "
              f"{versions['v2'][case_id]} | {versions['agent'][case_id]}")
    for name, actions in versions.items():
        exact, fraud = score(actions)
        print(f"{name}: exact {exact}/8; fraud/not-fraud {fraud}/8")
    with (PROJECT_FOLDER / "cases_agent" / "summary_agent.csv").open(
            encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    calls = [int(r["tool_calls"]) for r in rows]
    print(f"agent tool calls per case: {calls} (max 5)")
    for case_id in ("shared_ip_1", "ring_2"):
        print(f"check {case_id}: expected {EXPECTED_ACTIONS[case_id]}, "
              f"agent {versions['agent'][case_id]}")


if __name__ == "__main__":
    main()
