# This script runs a planned list of SQL files against the DuckDB database.
from pathlib import Path

# DuckDB provides the database connection and SQL engine.
import duckdb


# Start from the folder containing this script, so relative paths stay reliable.
PROJECT_FOLDER = Path(__file__).resolve().parent

# This is the one persistent database file.
DATABASE_PATH = PROJECT_FOLDER / "ato.duckdb"

# Later SQL files can be added to this list in the order they should run.
SQL_FILES = [
    "shared.sql",
    "flagged.sql",
    "rings.sql",
]


def main():
    # Open the existing database file.
    with duckdb.connect(str(DATABASE_PATH)) as database:
        # Run every SQL file in SQL_FILES, from first to last.
        for sql_filename in SQL_FILES:
            # Find the file inside the project folder.
            sql_path = PROJECT_FOLDER / sql_filename

            # Read the SQL text exactly as written in the file.
            sql_text = sql_path.read_text(encoding="utf-8")

            # Ask DuckDB to execute the SQL.
            result = database.execute(sql_text)

            # A SELECT statement returns rows and also has column information.
            # CREATE statements should run exactly as written without being wrapped.
            if (
                result.description is not None
                and sql_text.lstrip().upper().startswith(("SELECT", "WITH"))
            ):
                # Turn the returned result into a persistent table named shared_entities.
                # This does not change the SQL text in shared.sql.
                database.execute(
                    "CREATE OR REPLACE TABLE shared_entities AS "
                    + sql_text
                )

        # Read every row from both result tables after all SQL files have finished.
        shared_entities = database.execute(
            "SELECT * FROM shared_entities"
        ).fetchall()
        flagged_entities = database.execute(
            "SELECT * FROM flagged_entities"
        ).fetchall()

        shared_columns = [
            description[0]
            for description in database.execute("SELECT * FROM shared_entities").description
        ]
        flagged_columns = [
            description[0]
            for description in database.execute("SELECT * FROM flagged_entities").description
        ]

        # Count accounts for each ring type.
        ring_type_counts = database.execute(
            """
            SELECT ring_type, COUNT(*) AS account_count
            FROM ring_accounts
            GROUP BY ring_type
            ORDER BY ring_type
            """
        ).fetchall()

        # Count accounts that appear with more than one ring type.
        accounts_in_multiple_rings = database.execute(
            """
            SELECT COUNT(*)
            FROM (
                SELECT account_id
                FROM ring_accounts
                GROUP BY account_id
                HAVING COUNT(DISTINCT ring_type) > 1
            )
            """
        ).fetchone()[0]

        # Count all login rows in the lone-alert table.
        lone_alert_count = database.execute(
            "SELECT COUNT(*) FROM lone_alerts"
        ).fetchone()[0]

    # Print every shared_entities row with a heading line.
    print("shared_entities")
    print("\t".join(shared_columns))
    for row in shared_entities:
        print("\t".join("" if value is None else str(value) for value in row))

    # Print every flagged_entities row with a heading line.
    print("flagged_entities")
    print("\t".join(flagged_columns))
    for row in flagged_entities:
        print("\t".join("" if value is None else str(value) for value in row))

    # Print the ring and lone-alert summary counts.
    print("ring_accounts accounts by ring_type")
    for ring_type, account_count in ring_type_counts:
        print(f"{ring_type}: {account_count}")
    print(f"Accounts in more than one ring_type: {accounts_in_multiple_rings}")
    print(f"Lone alert rows: {lone_alert_count}")


if __name__ == "__main__":
    main()
