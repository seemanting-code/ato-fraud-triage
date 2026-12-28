# Read-only investigation tools for the agentic triage run.
# Every query is parameterised, capped, and opened read-only.
# These tools never read any answer key; they query only the logins table.
from pathlib import Path

import duckdb

PROJECT_FOLDER = Path(__file__).resolve().parent
DATABASE_PATH = PROJECT_FOLDER / "ato.duckdb"
MAX_ROWS = 20


def _connect():
    return duckdb.connect(str(DATABASE_PATH), read_only=True)


def _rows(cursor):
    columns = [d[0] for d in cursor.description]
    return [dict(zip(columns, row)) for row in cursor.fetchall()]


def account_logins(account_id: str) -> dict:
    """Summarise one account's login history."""
    with _connect() as db:
        summary = db.execute(
            """
            SELECT COUNT(*) AS logins,
                   SUM(CASE WHEN success = 0 THEN 1 ELSE 0 END) AS failures,
                   COUNT(DISTINCT ip_address) AS distinct_ips,
                   COUNT(DISTINCT device_id) AS distinct_devices,
                   COUNT(DISTINCT country) AS distinct_countries,
                   SUM(CASE WHEN mfa_result = 'sms_bypassed' THEN 1 ELSE 0 END) AS sms_bypassed,
                   SUM(CASE WHEN mfa_result = 'password_reset' THEN 1 ELSE 0 END) AS password_reset,
                   CAST(MIN(timestamp) AS VARCHAR) AS first_seen,
                   CAST(MAX(timestamp) AS VARCHAR) AS last_seen
            FROM logins WHERE account_id = ?
            """,
            [account_id],
        ).fetchone()
        countries = [r[0] for r in db.execute(
            "SELECT DISTINCT country FROM logins WHERE account_id = ? ORDER BY country",
            [account_id]).fetchall()]
    keys = ["logins", "failures", "distinct_ips", "distinct_devices",
            "distinct_countries", "sms_bypassed", "password_reset",
            "first_seen", "last_seen"]
    return {"account_id": account_id, **dict(zip(keys, summary)),
            "countries": countries}


def device_summary(device_id: str) -> dict:
    """Summarise activity on one device across all accounts."""
    with _connect() as db:
        row = db.execute(
            """
            SELECT COUNT(DISTINCT account_id) AS accounts, COUNT(*) AS logins,
                   SUM(CASE WHEN success = 0 THEN 1 ELSE 0 END) AS failures,
                   SUM(CASE WHEN mfa_result IN ('sms_bypassed','password_reset')
                            THEN 1 ELSE 0 END) AS mfa_flags,
                   COUNT(DISTINCT ip_address) AS distinct_ips,
                   COUNT(DISTINCT country) AS distinct_countries
            FROM logins WHERE device_id = ?
            """,
            [device_id],
        ).fetchone()
    keys = ["accounts", "logins", "failures", "mfa_flags",
            "distinct_ips", "distinct_countries"]
    return {"device_id": device_id, **dict(zip(keys, row))}


def ip_prevalence(ip_address: str) -> dict:
    """Summarise activity from one IP across all accounts."""
    with _connect() as db:
        row = db.execute(
            """
            SELECT COUNT(DISTINCT account_id) AS accounts, COUNT(*) AS logins,
                   SUM(CASE WHEN success = 0 THEN 1 ELSE 0 END) AS failures,
                   SUM(CASE WHEN mfa_result IN ('sms_bypassed','password_reset')
                            THEN 1 ELSE 0 END) AS mfa_flags,
                   COUNT(DISTINCT device_id) AS distinct_devices,
                   COUNT(DISTINCT country) AS distinct_countries,
                   COUNT(DISTINCT user_agent) AS distinct_user_agents
            FROM logins WHERE ip_address = ?
            """,
            [ip_address],
        ).fetchone()
    keys = ["accounts", "logins", "failures", "mfa_flags",
            "distinct_devices", "distinct_countries", "distinct_user_agents"]
    return {"ip_address": ip_address, **dict(zip(keys, row))}


def ring_members(entity_type: str, entity: str) -> dict:
    """List accounts (capped) sharing one device or IP, with their totals."""
    column = {"device": "device_id", "ip": "ip_address"}.get(entity_type)
    if column is None:
        return {"error": "entity_type must be 'device' or 'ip'"}
    with _connect() as db:
        total = db.execute(
            f"SELECT COUNT(DISTINCT account_id) FROM logins WHERE {column} = ?",
            [entity]).fetchone()[0]
        members = _rows(db.execute(
            f"""
            SELECT account_id, COUNT(*) AS logins,
                   SUM(CASE WHEN success = 0 THEN 1 ELSE 0 END) AS failures,
                   SUM(CASE WHEN mfa_result IN ('sms_bypassed','password_reset')
                            THEN 1 ELSE 0 END) AS mfa_flags
            FROM logins WHERE {column} = ?
            GROUP BY account_id ORDER BY mfa_flags DESC, failures DESC
            LIMIT {MAX_ROWS}
            """,
            [entity]))
    return {"entity_type": entity_type, "entity": entity,
            "total_accounts": total, "members_shown": len(members),
            "members": members}


TOOLS = {
    "account_logins": account_logins,
    "device_summary": device_summary,
    "ip_prevalence": ip_prevalence,
    "ring_members": ring_members,
}

TOOL_SCHEMAS = [
    {"type": "function", "function": {
        "name": "account_logins",
        "description": "Summarise one account's login history: counts, failures, MFA flags, countries.",
        "parameters": {"type": "object", "properties": {
            "account_id": {"type": "string"}}, "required": ["account_id"]}}},
    {"type": "function", "function": {
        "name": "device_summary",
        "description": "Summarise activity on one device across all accounts.",
        "parameters": {"type": "object", "properties": {
            "device_id": {"type": "string"}}, "required": ["device_id"]}}},
    {"type": "function", "function": {
        "name": "ip_prevalence",
        "description": "Summarise activity from one IP address across all accounts.",
        "parameters": {"type": "object", "properties": {
            "ip_address": {"type": "string"}}, "required": ["ip_address"]}}},
    {"type": "function", "function": {
        "name": "ring_members",
        "description": "List accounts sharing one device or IP, with per-account totals.",
        "parameters": {"type": "object", "properties": {
            "entity_type": {"type": "string", "enum": ["device", "ip"]},
            "entity": {"type": "string"}},
            "required": ["entity_type", "entity"]}}},
]
