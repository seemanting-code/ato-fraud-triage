# Compare v1, v2 and the agentic run with the same expected actions
# and scoring as evaluate.py. Existing result files are read, not changed.
import argparse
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
    parser = argparse.ArgumentParser()
    parser.add_argument("--folder", default="cases_agent",
                        help="folder with summary_agent.csv (default cases_agent)")
    args = parser.parse_args()
    folder = PROJECT_FOLDER / args.folder
    versions = {
        "v1": read_actions(PROJECT_FOLDER / "cases" / "summary.csv"),
        "v2": read_actions(PROJECT_FOLDER / "cases_v2" / "summary_v2.csv"),
        "agent": read_actions(folder / "summary_agent.csv"),
    }
    print("case | expected | v1 | v2 | agent")
    for case_id, expected in EXPECTED_ACTIONS.items():
        print(f"{case_id} | {expected} | {versions['v1'][case_id]} | "
              f"{versions['v2'][case_id]} | {versions['agent'][case_id]}")
    for name, actions in versions.items():
        exact, fraud = score(actions)
        print(f"{name}: exact {exact}/8; fraud/not-fraud {fraud}/8")
    with (folder / "summary_agent.csv").open(
            encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    calls = [int(r["tool_calls"]) for r in rows]
    print(f"agent tool calls per case: {calls} (max 5)")
    failed = [r["case_id"] for r in rows if r.get("status") not in (None, "", "ok")]
    print(f"agent cases not ok: {failed if failed else 'none'}")
    errors = [int(r.get("tool_errors") or 0) for r in rows]
    print(f"agent tool errors per case: {errors} (total {sum(errors)})")
    # Same shape as evaluation_results.csv, with agent columns added.
    fields = ["case", "expected", "v1_action", "v1_exact_mark",
              "v1_fraud_mark", "v2_action", "v2_exact_mark",
              "v2_fraud_mark", "agent_action", "agent_exact_mark",
              "agent_fraud_mark"]
    def mark(ok): return "correct" if ok else "wrong"
    out_rows = []
    for case_id, expected in EXPECTED_ACTIONS.items():
        row = {"case": case_id, "expected": expected}
        for name in ("v1", "v2", "agent"):
            action = versions[name][case_id]
            row[f"{name}_action"] = action
            row[f"{name}_exact_mark"] = mark(action == expected)
            row[f"{name}_fraud_mark"] = mark(
                (action != "ignore") == (expected != "ignore"))
        out_rows.append(row)
    totals = {"case": "TOTAL", "expected": ""}
    for name in ("v1", "v2", "agent"):
        exact, fraud = score(versions[name])
        totals[f"{name}_action"] = ""
        totals[f"{name}_exact_mark"] = f"{exact}/8"
        totals[f"{name}_fraud_mark"] = f"{fraud}/8"
    out_rows.append(totals)
    with (PROJECT_FOLDER / "evaluation_agent.csv").open(
            "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader(); writer.writerows(out_rows)
    print("Saved results to evaluation_agent.csv")
    for case_id in ("shared_ip_1", "ring_2"):
        print(f"check {case_id}: expected {EXPECTED_ACTIONS[case_id]}, "
              f"agent {versions['agent'][case_id]}")


if __name__ == "__main__":
    main()
