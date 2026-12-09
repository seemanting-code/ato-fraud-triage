# This script asks the local Ollama model to write a structured note for each packet.
import argparse
import csv
import json
import time
from pathlib import Path

import ollama


PROJECT_FOLDER = Path(__file__).resolve().parent
PACKETS_FOLDER = PROJECT_FOLDER / "packets"
CASES_FOLDER = PROJECT_FOLDER / "cases_v2"
SUMMARY_FILENAME = "summary_v2.csv"
MODEL_NAME = "llama3.1:8b"

# This is the investigator guidance supplied for the model.
SYSTEM_PROMPT = (
    "You are a senior fraud investigator writing a case note for a reviewer. "
    "Use ONLY the facts in the evidence packet. Never invent numbers, account IDs "
    "or dates, and never copy numbers from this prompt. If evidence is thin, say so "
    "and lower your confidence. The summary is max 4 sentences. Recommend exactly "
    "one action and say what extra evidence would change your mind. Think about "
    "innocent explanations too (for example a shared office network). "
    "Many accounts sharing one IP is not fraud by itself. If there are no failed "
    "logins, no MFA bypass or reset, normal mixed devices and normal hours, treat "
    "it as benign shared access like an office and choose ignore. Use "
    "block_and_escalate only for large coordinated groups or confirmed MFA bypass. "
    "Only quote facts that appear in the packet. Do not invent numbers or locations."
)

REQUIRED_FIELDS = {
    "summary",
    "key_signals",
    "likely_pattern",
    "confidence",
    "recommended_action",
    "missing_evidence",
}
CONFIDENCE_LEVELS = {"low", "medium", "high"}
RECOMMENDED_ACTIONS = {
    "ignore",
    "monitor",
    "step_up_verification",
    "block_and_escalate",
}


def parse_arguments():
    # Let the investigator choose how many packets to process for a test run.
    parser = argparse.ArgumentParser(
        description="Create local Ollama triage notes from evidence packets."
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=8,
        help="maximum number of packet files to process (default: 8)",
    )
    arguments = parser.parse_args()
    if arguments.limit < 1:
        parser.error("--limit must be at least 1")
    return arguments


def validate_note(response_text):
    # Parse the model's response and check that its fields and values are usable.
    try:
        note = json.loads(response_text)
    except json.JSONDecodeError as error:
        raise ValueError(f"response is not valid JSON: {error}") from error

    if not isinstance(note, dict):
        raise ValueError("the JSON response must be an object")

    actual_fields = set(note)
    if actual_fields != REQUIRED_FIELDS:
        missing = sorted(REQUIRED_FIELDS - actual_fields)
        unexpected = sorted(actual_fields - REQUIRED_FIELDS)
        raise ValueError(
            f"incorrect fields; missing={missing}, unexpected={unexpected}"
        )

    for field in ("summary", "likely_pattern"):
        if not isinstance(note[field], str):
            raise ValueError(f"{field} must be a string")

    for field in ("key_signals", "missing_evidence"):
        if not isinstance(note[field], list) or not all(
            isinstance(item, str) for item in note[field]
        ):
            raise ValueError(f"{field} must be a list of strings")

    if (
        not isinstance(note["confidence"], str)
        or note["confidence"] not in CONFIDENCE_LEVELS
    ):
        raise ValueError("confidence must be low, medium, or high")

    if (
        not isinstance(note["recommended_action"], str)
        or note["recommended_action"] not in RECOMMENDED_ACTIONS
    ):
        raise ValueError("recommended_action is not an allowed action")

    return note


def request_note(packet, packet_text):
    # Give the model the required output shape and the evidence packet.
    user_message = (
        "Return a JSON object with exactly these fields: summary (string), "
        "key_signals (list of strings), likely_pattern (string), confidence "
        "(low, medium, or high), recommended_action (ignore, monitor, "
        "step_up_verification, or block_and_escalate), and "
        "missing_evidence (list of strings). Use no extra fields.\n\n"
        "Evidence packet:\n"
        f"{packet_text}"
    )
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": user_message},
    ]

    for attempt in range(2):
        response = ollama.chat(
            model=MODEL_NAME,
            messages=messages,
            format="json",
            options={"temperature": 0},
        )
        response_text = response["message"]["content"]

        try:
            return validate_note(response_text)
        except ValueError as error:
            if attempt == 1:
                raise ValueError(
                    f"model response remained invalid after one retry: {error}"
                ) from error

            # Ask once more, explaining the validation issue without changing evidence.
            messages.extend(
                [
                    {"role": "assistant", "content": response_text},
                    {
                        "role": "user",
                        "content": (
                            f"Your previous response failed validation: {error}. "
                            "Return corrected JSON only, with exactly the required "
                            "fields and allowed values."
                        ),
                    },
                ]
            )

    raise RuntimeError("model response retry loop ended unexpectedly")


def write_summary_csv(summary_rows):
    # Save the finished notes' key review fields in a spreadsheet-friendly file.
    summary_path = CASES_FOLDER / SUMMARY_FILENAME
    with summary_path.open("w", encoding="utf-8", newline="") as summary_file:
        writer = csv.DictWriter(
            summary_file,
            fieldnames=[
                "case_id",
                "likely_pattern",
                "confidence",
                "recommended_action",
            ],
        )
        writer.writeheader()
        writer.writerows(summary_rows)


def main():
    # Read packet files in a predictable order and make the output folder if needed.
    arguments = parse_arguments()
    packet_files = sorted(PACKETS_FOLDER.glob("*.json"))[: arguments.limit]
    if not packet_files:
        raise FileNotFoundError(f"No JSON evidence packets found in {PACKETS_FOLDER}")
    CASES_FOLDER.mkdir(exist_ok=True)

    summary_rows = []
    for packet_path in packet_files:
        case_id = packet_path.stem
        case_started = time.perf_counter()
        try:
            packet_text = packet_path.read_text(encoding="utf-8")
            packet = json.loads(packet_text)
            note = request_note(packet, packet_text)

            # Save only the validated note, with no case label added to its contents.
            note_path = CASES_FOLDER / f"case_{case_id}.json"
            note_path.write_text(json.dumps(note, indent=2), encoding="utf-8")

            summary_rows.append(
                {
                    "case_id": case_id,
                    "likely_pattern": note["likely_pattern"],
                    "confidence": note["confidence"],
                    "recommended_action": note["recommended_action"],
                }
            )
            write_summary_csv(summary_rows)
        finally:
            elapsed_seconds = time.perf_counter() - case_started
            print(f"{case_id}: {elapsed_seconds:.2f} seconds")

    print(f"Completed {len(summary_rows)} case(s).")


if __name__ == "__main__":
    main()
