# This script reads the tables already built in DuckDB and writes JSON evidence packets.
from pathlib import Path
import json

# DuckDB reads the tables without using a CSV or answer-key file.
import duckdb


PROJECT_FOLDER = Path(__file__).resolve().parent
DATABASE_PATH = PROJECT_FOLDER / "ato.duckdb"
PACKETS_FOLDER = PROJECT_FOLDER / "packets"


def timestamp_text(value):
    # Convert a database timestamp into a portable JSON string.
    return value.isoformat(sep=" ") if value is not None else None


def ordered_values(database, column, table, where_clause="", parameters=None):
    # Read distinct text values in alphabetical order for consistent JSON packets.
    if parameters is None:
        parameters = []
    sql = (
        f"SELECT DISTINCT {column} FROM {table} "
        f"{where_clause} "
        f"ORDER BY {column}"
    )
    return [row[0] for row in database.execute(sql, parameters).fetchall()]


PACKETS_FOLDER.mkdir(exist_ok=True)

# Remove only old JSON packet files so this run leaves exactly the eight packets.
for old_packet in PACKETS_FOLDER.glob("*.json"):
    old_packet.unlink()

packet_names = []

with duckdb.connect(str(DATABASE_PATH)) as database:
    # Loud and quiet cases use the flagged_entities table.
    for ring_type, case_name in (("loud", "ring_1"), ("quiet", "ring_2")):
        entity_rows = database.execute(
            """
            SELECT entity_type, entity, accounts, logins, failures, mfa_flags
            FROM flagged_entities
            WHERE ring_type = ?
            ORDER BY accounts DESC, entity_type, entity
            """,
            [ring_type],
        ).fetchall()

        entities = [
            {
                "entity_type": entity_type,
                "entity": entity,
                "accounts": accounts,
                "logins": logins,
                "failures": failures,
                "mfa_flags": mfa_flags,
            }
            for entity_type, entity, accounts, logins, failures, mfa_flags in entity_rows
        ]

        # Build a WHERE clause that matches each login against the listed entities.
        conditions = []
        parameters = []
        for entity_type, entity, *_ in entity_rows:
            if entity_type == "device":
                conditions.append("device_id = ?")
            elif entity_type == "ip":
                conditions.append("ip_address = ?")
            else:
                continue
            parameters.append(entity)

        if conditions:
            ring_where = "WHERE " + " OR ".join(conditions)
        else:
            ring_where = "WHERE FALSE"

        summary_row = database.execute(
            f"""
            SELECT
                COUNT(DISTINCT account_id),
                COUNT(*),
                SUM(CASE WHEN success = 0 THEN 1 ELSE 0 END),
                SUM(CASE WHEN success = 1 THEN 1 ELSE 0 END),
                SUM(CASE WHEN mfa_result = 'sms_bypassed' THEN 1 ELSE 0 END),
                SUM(CASE WHEN mfa_result = 'password_reset' THEN 1 ELSE 0 END),
                MIN(timestamp),
                MAX(timestamp)
            FROM logins
            {ring_where}
            """,
            parameters,
        ).fetchone()

        countries = [
            row[0]
            for row in database.execute(
                f"SELECT DISTINCT country FROM logins {ring_where} ORDER BY country",
                parameters,
            ).fetchall()
        ]
        user_agents = [
            row[0]
            for row in database.execute(
                f"SELECT DISTINCT user_agent FROM logins {ring_where} ORDER BY user_agent",
                parameters,
            ).fetchall()
        ]

        packet = {
            "entities": entities,
            "summary": {
                "accounts": summary_row[0],
                "logins": summary_row[1],
                "failed_logins": summary_row[2],
                "successful_logins": summary_row[3],
                "sms_bypassed": summary_row[4],
                "password_reset": summary_row[5],
                "countries": countries,
                "user_agents": user_agents,
                "first_timestamp": timestamp_text(summary_row[6]),
                "last_timestamp": timestamp_text(summary_row[7]),
            },
        }

        packet_name = f"{case_name}.json"
        (PACKETS_FOLDER / packet_name).write_text(
            json.dumps(packet, indent=2),
            encoding="utf-8",
        )
        packet_names.append(packet_name)

    # Lone packets use the first five lone_alerts rows in the requested order.
    lone_rows = database.execute(
        """
        SELECT login_id, account_id, timestamp, ip_address, device_id,
               country, user_agent, mfa_result
        FROM lone_alerts
        ORDER BY timestamp, login_id
        LIMIT 5
        """
    ).fetchall()

    for number, lone_row in enumerate(lone_rows, start=1):
        login_id, account_id, timestamp, ip_address, device_id, country, user_agent, mfa_result = lone_row

        other_logins = database.execute(
            """
            SELECT country, user_agent, device_id
            FROM logins
            WHERE account_id = ?
              AND login_id <> ?
            """,
            [account_id, login_id],
        ).fetchall()

        packet = {
            "login": {
                "login_id": login_id,
                "account_id": account_id,
                "timestamp": timestamp_text(timestamp),
                "ip_address": ip_address,
                "device_id": device_id,
                "country": country,
                "user_agent": user_agent,
                "mfa_result": mfa_result,
            },
            "other_logins": {
                "count": len(other_logins),
                "countries": sorted({row[0] for row in other_logins}),
                "user_agents": sorted({row[1] for row in other_logins}),
                "devices": len({row[2] for row in other_logins}),
            },
        }

        packet_name = f"lone_{number}.json"
        (PACKETS_FOLDER / packet_name).write_text(
            json.dumps(packet, indent=2),
            encoding="utf-8",
        )
        packet_names.append(packet_name)

    # The shared_ip case is the shared entity absent from every flagged entity.
    shared_ip_row = database.execute(
        """
        SELECT entity_type, entity, accounts, logins, failures, mfa_flags
        FROM shared_entities
        WHERE entity_type = 'ip'
          AND NOT EXISTS (
              SELECT 1
              FROM flagged_entities
              WHERE flagged_entities.entity_type = 'ip'
                AND flagged_entities.entity = shared_entities.entity
          )
        LIMIT 1
        """
    ).fetchone()

    entity_type, entity, accounts, logins, failures, mfa_flags = shared_ip_row
    shared_summary = database.execute(
        """
        SELECT
            COUNT(DISTINCT account_id),
            COUNT(*),
            SUM(CASE WHEN success = 0 THEN 1 ELSE 0 END),
            COUNT(DISTINCT device_id),
            MIN(timestamp),
            MAX(timestamp)
        FROM logins
        WHERE ip_address = ?
        """,
        [entity],
    ).fetchone()

    packet = {
        "entity_type": entity_type,
        "entity": entity,
        "accounts": accounts,
        "logins": logins,
        "failures": failures,
        "mfa_flags": mfa_flags,
        "summary": {
            "accounts": shared_summary[0],
            "logins": shared_summary[1],
            "failed_logins": shared_summary[2],
            "distinct_devices": shared_summary[3],
            "countries": [
                row[0]
                for row in database.execute(
                    "SELECT DISTINCT country FROM logins WHERE ip_address = ? ORDER BY country",
                    [entity],
                ).fetchall()
            ],
            "user_agents": [
                row[0]
                for row in database.execute(
                    "SELECT DISTINCT user_agent FROM logins WHERE ip_address = ? ORDER BY user_agent",
                    [entity],
                ).fetchall()
            ],
            "first_timestamp": timestamp_text(shared_summary[4]),
            "last_timestamp": timestamp_text(shared_summary[5]),
        },
    }

    packet_name = "shared_ip_1.json"
    (PACKETS_FOLDER / packet_name).write_text(
        json.dumps(packet, indent=2),
        encoding="utf-8",
    )
    packet_names.append(packet_name)

print("Packet files written:")
for packet_name in packet_names:
    print(packet_name)
print(f"Total: {len(packet_names)}")
