# Compare the two sets of model recommendations with the investigator's expected actions.
import csv
from pathlib import Path


PROJECT_FOLDER = Path(__file__).resolve().parent
V1_SUMMARY_PATH = PROJECT_FOLDER / "cases" / "summary.csv"
V2_SUMMARY_PATH = PROJECT_FOLDER / "cases_v2" / "summary_v2.csv"
RESULTS_PATH = PROJECT_FOLDER / "evaluation_results.csv"

# An "ignore" recommendation is the expected not-fraud outcome; all others are fraud.
EXPECTED_ACTIONS = {
    "ring_1": "block_and_escalate",
    "ring_2": "block_and_escalate",
    "shared_ip_1": "ignore",
    "lone_1": "step_up_verification",
    "lone_2": "step_up_verification",
    "lone_3": "step_up_verification",
    "lone_4": "step_up_verification",
    "lone_5": "step_up_verification",
}

CSV_FIELDS = [
    "case",
    "expected",
    "v1_action",
    "v1_exact_mark",
    "v1_fraud_mark",
    "v2_action",
    "v2_exact_mark",
    "v2_fraud_mark",
]


def read_actions(csv_path):
    # Read each case's recommended action from a summary file.
    actions = {}
    with csv_path.open(encoding="utf-8", newline="") as summary_file:
        for row in csv.DictReader(summary_file):
            case_id = row["case_id"]
            if case_id in actions:
                raise ValueError(f"{csv_path} contains duplicate case {case_id}")
            actions[case_id] = row["recommended_action"]

    missing_cases = sorted(set(EXPECTED_ACTIONS) - set(actions))
    if missing_cases:
        raise ValueError(f"{csv_path} is missing cases: {', '.join(missing_cases)}")
    return actions


def mark(is_correct):
    # Turn a true/false score into the requested plain-English mark.
    return "correct" if is_correct else "wrong"


def main():
    v1_actions = read_actions(V1_SUMMARY_PATH)
    v2_actions = read_actions(V2_SUMMARY_PATH)

    result_rows = []
    v1_exact_total = 0
    v1_fraud_total = 0
    v2_exact_total = 0
    v2_fraud_total = 0

    for case_id, expected_action in EXPECTED_ACTIONS.items():
        v1_action = v1_actions[case_id]
        v2_action = v2_actions[case_id]

        # V1 cannot use the newer action labels, so compare fraud/not-fraud separately.
        expected_fraud = expected_action != "ignore"
        v1_exact = v1_action == expected_action
        v1_fraud = (v1_action != "ignore") == expected_fraud
        v2_exact = v2_action == expected_action
        v2_fraud = (v2_action != "ignore") == expected_fraud

        v1_exact_total += v1_exact
        v1_fraud_total += v1_fraud
        v2_exact_total += v2_exact
        v2_fraud_total += v2_fraud

        result_rows.append(
            {
                "case": case_id,
                "expected": expected_action,
                "v1_action": v1_action,
                "v1_exact_mark": mark(v1_exact),
                "v1_fraud_mark": mark(v1_fraud),
                "v2_action": v2_action,
                "v2_exact_mark": mark(v2_exact),
                "v2_fraud_mark": mark(v2_fraud),
            }
        )

    # Print the cases and both kinds of correct/wrong marks in aligned columns.
    display_fields = [
        "case",
        "expected",
        "v1_action",
        "v1_exact_mark",
        "v1_fraud_mark",
        "v2_action",
        "v2_exact_mark",
        "v2_fraud_mark",
    ]
    widths = {
        field: max(
            len(field),
            *(len(str(row[field])) for row in result_rows),
        )
        for field in display_fields
    }
    print(" | ".join(field.ljust(widths[field]) for field in display_fields))
    print("-+-".join("-" * widths[field] for field in display_fields))
    for row in result_rows:
        print(" | ".join(str(row[field]).ljust(widths[field]) for field in display_fields))

    case_count = len(result_rows)
    totals_row = {
        "case": "TOTAL",
        "expected": "",
        "v1_action": "",
        "v1_exact_mark": f"{v1_exact_total}/{case_count}",
        "v1_fraud_mark": f"{v1_fraud_total}/{case_count}",
        "v2_action": "",
        "v2_exact_mark": f"{v2_exact_total}/{case_count}",
        "v2_fraud_mark": f"{v2_fraud_total}/{case_count}",
    }
    result_rows.append(totals_row)

    print(
        f"\nV1 totals: exact action {v1_exact_total}/{case_count}; "
        f"fraud/not-fraud {v1_fraud_total}/{case_count}"
    )
    print(
        f"V2 totals: exact action {v2_exact_total}/{case_count}; "
        f"fraud/not-fraud {v2_fraud_total}/{case_count}"
    )

    # Save the per-case comparisons and both versions' totals to one CSV file.
    with RESULTS_PATH.open("w", encoding="utf-8", newline="") as results_file:
        writer = csv.DictWriter(results_file, fieldnames=CSV_FIELDS)
        writer.writeheader()
        writer.writerows(result_rows)
    print(f"Saved results to {RESULTS_PATH.name}")


if __name__ == "__main__":
    main()
