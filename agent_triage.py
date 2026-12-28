# Agentic triage: the model gets only the alert, chooses its own tool
# calls (max 5), then writes the same JSON case note fields as triage.py.
# It recommends only; a human decides. Every trajectory is logged.
# The agent and tools never read any answer key.
import argparse
import csv
import json
import time
from pathlib import Path

from tools import TOOLS, TOOL_SCHEMAS
MODEL_NAME = "llama3.1:8b"
REQUIRED_FIELDS = {"summary", "key_signals", "likely_pattern", "confidence",
                   "recommended_action", "missing_evidence"}


def validate_note(response_text):
    """Same note fields and allowed values as triage.py."""
    try:
        note = json.loads(response_text)
    except json.JSONDecodeError as error:
        raise ValueError(f"response is not valid JSON: {error}") from error
    if not isinstance(note, dict) or set(note) != REQUIRED_FIELDS:
        raise ValueError("note must be an object with exactly the required fields")
    if note["confidence"] not in {"low", "medium", "high"}:
        raise ValueError("confidence must be low, medium, or high")
    if note["recommended_action"] not in {"ignore", "monitor",
            "step_up_verification", "block_and_escalate"}:
        raise ValueError("recommended_action is not an allowed action")
    return note

PROJECT_FOLDER = Path(__file__).resolve().parent
OUT_FOLDER = PROJECT_FOLDER / "cases_agent"
MAX_TOOL_CALLS = 5

# Frozen before the scored run. Any change must be recorded with its reason
# in the README; scored cases are not re-run after a change without
# labelling the new version.
SYSTEM_PROMPT = (
    "You are a senior fraud investigator triaging an account-takeover alert. "
    "You get only the alert. Use the tools to gather evidence before writing "
    "your note; you choose which tools to call and in what order, at most "
    f"{MAX_TOOL_CALLS} calls. Use ONLY facts returned by tools. Never invent "
    "numbers, account IDs or dates. Think about innocent explanations too "
    "(for example a shared office network): many accounts sharing one IP is "
    "not fraud by itself. If evidence is thin, say so and lower confidence. "
    "Recommend exactly one action; a human investigator makes the decision. "
    "When you have enough evidence, stop calling tools and return a JSON "
    "object with exactly these fields: summary (string, max 4 sentences), "
    "key_signals (list of strings), likely_pattern (string), confidence "
    "(low, medium, or high), recommended_action (ignore, monitor, "
    "step_up_verification, or block_and_escalate), missing_evidence "
    "(list of strings). No extra fields."
)


def load_alerts():
    """Minimal alerts: identifiers only, no pre-built evidence packet."""
    import duckdb
    alerts = {}
    with duckdb.connect(str(PROJECT_FOLDER / "ato.duckdb"), read_only=True) as db:
        for ring_type, case_id in (("loud", "ring_1"), ("quiet", "ring_2")):
            entity_type, entity = db.execute(
                """SELECT entity_type, entity FROM flagged_entities
                   WHERE ring_type = ? ORDER BY accounts DESC LIMIT 1""",
                [ring_type]).fetchone()
            alerts[case_id] = (f"Alert: {entity_type} {entity} is shared by "
                               "many accounts and flagged for review.")
        lone = db.execute(
            """SELECT account_id, ip_address, device_id, mfa_result
               FROM lone_alerts ORDER BY timestamp, login_id LIMIT 5""").fetchall()
        for number, (account_id, ip, device, mfa) in enumerate(lone, 1):
            alerts[f"lone_{number}"] = (
                f"Alert: account {account_id} had a login with mfa_result "
                f"{mfa} from IP {ip} on device {device}.")
        entity = db.execute(
            """SELECT entity FROM shared_entities WHERE entity_type = 'ip'
               AND NOT EXISTS (SELECT 1 FROM flagged_entities
                               WHERE flagged_entities.entity_type = 'ip'
                                 AND flagged_entities.entity = shared_entities.entity)
               LIMIT 1""").fetchone()[0]
        alerts["shared_ip_1"] = (f"Alert: IP {entity} is shared by multiple "
                                 "accounts and flagged for review.")
    return alerts


def run_case(case_id, alert, chat):
    """chat(messages, tools) -> message dict with content/tool_calls."""
    messages = [{"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": alert}]
    trajectory = []
    started = time.perf_counter()
    for _ in range(MAX_TOOL_CALLS + 1):
        message = chat(messages, TOOL_SCHEMAS)
        calls = message.get("tool_calls") or []
        if not calls:
            note = validate_note(message["content"])
            return note, trajectory, time.perf_counter() - started
        if len(trajectory) + len(calls) > MAX_TOOL_CALLS:
            calls = calls[: MAX_TOOL_CALLS - len(trajectory)]
        messages.append({"role": "assistant", "content": message.get("content", ""),
                         "tool_calls": calls})
        for call in calls:
            name = call["function"]["name"]
            arguments = call["function"].get("arguments") or {}
            if isinstance(arguments, str):
                try:
                    arguments = json.loads(arguments)
                except json.JSONDecodeError:
                    arguments = {}
            try:
                result = TOOLS[name](**arguments)
            except Exception as error:  # logged, not hidden
                result = {"error": f"{type(error).__name__}: {error}"}
            trajectory.append({"tool": name, "input": arguments,
                               "result": result})
            messages.append({"role": "tool", "name": name,
                             "content": json.dumps(result, default=str)})
        if len(trajectory) >= MAX_TOOL_CALLS:
            messages.append({"role": "user", "content":
                             "Tool budget used. Return the JSON case note now."})
    raise ValueError(f"{case_id}: no valid note within tool budget")


def ollama_chat(messages, tools):
    import ollama
    response = ollama.chat(model=MODEL_NAME, messages=messages, tools=tools,
                           options={"temperature": 0})
    message = response["message"]
    return {"content": message.get("content", ""),
            "tool_calls": message.get("tool_calls") or []}


def mock_chat_factory():
    """Deterministic pipeline check only — not a finding about any model."""
    state = {"step": 0}
    def chat(messages, tools):
        state["step"] += 1
        if state["step"] == 1:
            alert = messages[-1]["content"]
            if "device dev_" in alert:
                device = alert.split("device ")[1].split()[0].strip(".")
                call = {"function": {"name": "device_summary",
                                     "arguments": {"device_id": device}}}
            elif "IP " in alert:
                ip = alert.split("IP ")[1].split()[0].strip(".")
                call = {"function": {"name": "ip_prevalence",
                                     "arguments": {"ip_address": ip}}}
            else:
                call = {"function": {"name": "ring_members",
                                     "arguments": {"entity_type": "ip",
                                                   "entity": "0.0.0.0"}}}
            return {"content": "", "tool_calls": [call]}
        return {"content": json.dumps({
            "summary": "Mock pipeline note.", "key_signals": ["mock"],
            "likely_pattern": "mock", "confidence": "low",
            "recommended_action": "monitor",
            "missing_evidence": ["real model run"]}), "tool_calls": []}
    return chat


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mock", action="store_true",
                        help="pipeline check with a deterministic fake model")
    parser.add_argument("--limit", type=int, default=8)
    args = parser.parse_args()
    alerts = load_alerts()
    OUT_FOLDER.mkdir(exist_ok=True)
    rows = []
    for index, (case_id, alert) in enumerate(sorted(alerts.items())[:args.limit], 1):
        print(f"{index}/{min(args.limit, len(alerts))} {case_id} ...", flush=True)
        chat = mock_chat_factory() if args.mock else ollama_chat
        note, trajectory, seconds = run_case(case_id, alert, chat)
        (OUT_FOLDER / f"case_{case_id}.json").write_text(
            json.dumps(note, indent=2), encoding="utf-8")
        (OUT_FOLDER / f"trajectory_{case_id}.json").write_text(
            json.dumps({"case_id": case_id, "alert": alert,
                        "model": "mock" if args.mock else MODEL_NAME,
                        "tool_calls": trajectory,
                        "seconds": round(seconds, 2)}, indent=2, default=str),
            encoding="utf-8")
        rows.append({"case_id": case_id, "likely_pattern": note["likely_pattern"],
                     "confidence": note["confidence"],
                     "recommended_action": note["recommended_action"],
                     "tool_calls": len(trajectory),
                     "seconds": round(seconds, 2)})
        print(f"  {len(trajectory)} tool call(s), {seconds:.1f}s, "
              f"action={note['recommended_action']}")
    with (OUT_FOLDER / "summary_agent.csv").open("w", newline="",
                                                 encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader(); writer.writerows(rows)
    print(f"Completed {len(rows)} case(s).")


if __name__ == "__main__":
    main()
