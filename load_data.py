# This script opens the investigation data and creates one reusable DuckDB database.
from pathlib import Path

# DuckDB provides the database engine that stores and queries the login records.
import duckdb


# Start from the folder that contains this script, so it works even if run elsewhere.
PROJECT_FOLDER = Path(__file__).resolve().parent

# This is the CSV file that contains only the login activity.
CSV_PATH = PROJECT_FOLDER / "data" / "synthetic_ato_logins_10k.csv"

# This is the one persistent database file used by the project.
DATABASE_PATH = PROJECT_FOLDER / "ato.duckdb"


def main():
    # Connect to DuckDB and automatically create ato.duckdb if it does not exist.
    with duckdb.connect(str(DATABASE_PATH)) as database:
        # Replace the logins table each run, then load every column from the CSV.
        # Explicitly convert timestamp text into a real timestamp for accurate date checks.
        database.execute(
            """
            CREATE OR REPLACE TABLE logins AS
            SELECT
                login_id,
                CAST(timestamp AS TIMESTAMP) AS timestamp,
                account_id,
                ip_address,
                device_id,
                user_agent,
                country,
                success,
                mfa_result
            FROM read_csv_auto(?, header = true)
            """,
            [str(CSV_PATH)],
        )

        # Count every row in the loaded login table.
        row_count = database.execute("SELECT COUNT(*) FROM logins").fetchone()[0]

        # Count unique account_id values; each account is counted once.
        distinct_account_count = database.execute(
            "SELECT COUNT(DISTINCT account_id) FROM logins"
        ).fetchone()[0]

        # Find the oldest and newest login timestamps.
        earliest_timestamp, latest_timestamp = database.execute(
            "SELECT MIN(timestamp), MAX(timestamp) FROM logins"
        ).fetchone()

        # Group login rows by mfa_result so there is one count for each value.
        mfa_counts = database.execute(
            """
            SELECT mfa_result, COUNT(*) AS row_count
            FROM logins
            GROUP BY mfa_result
            ORDER BY mfa_result
            """
        ).fetchall()

    # Print the requested investigation summary after the database connection closes.
    print(f"Number of rows: {row_count}")
    print(f"Distinct account_id: {distinct_account_count}")
    print(f"Earliest timestamp: {earliest_timestamp}")
    print(f"Latest timestamp: {latest_timestamp}")
    print("mfa_result counts:")

    # Print one line for each MFA result and its row count.
    for mfa_result, count in mfa_counts:
        print(f"  {mfa_result}: {count}")


if __name__ == "__main__":
    main()
