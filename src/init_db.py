import argparse
import csv
import hashlib
import json
import re
import sqlite3
from contextlib import closing
from datetime import datetime
from pathlib import Path, PurePosixPath, PureWindowsPath

ROOT = Path(__file__).resolve().parents[1]
CSV_FILE = ROOT / "data" / "authentication_logs.csv"
DB_FILE = ROOT / "data" / "authwatch.db"

AUTH_FIELDS = (
    "timestamp", "username", "source_ip", "country", "event_type",
    "status", "device", "attack_type",
)

CREATE_TABLE = """
CREATE TABLE IF NOT EXISTS security_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    username TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    country TEXT NOT NULL,
    event_type TEXT NOT NULL,
    status TEXT NOT NULL,
    device TEXT NOT NULL,
    attack_type TEXT NOT NULL,
    host TEXT
);
"""

CREATE_INTEGRITY_TABLE = """
CREATE TABLE IF NOT EXISTS file_integrity_events (
    event_id TEXT PRIMARY KEY NOT NULL,
    timestamp TEXT NOT NULL,
    host TEXT NOT NULL,
    path TEXT NOT NULL,
    change_type TEXT NOT NULL CHECK(change_type IN ('NEW', 'MODIFIED', 'DELETED')),
    previous_sha256 TEXT,
    current_sha256 TEXT
);
"""

INTEGRITY_FIELDS = (
    "event_id", "timestamp", "host", "path", "change_type",
    "previous_sha256", "current_sha256",
)

SHA256_PATTERN = re.compile(r"[0-9a-f]{64}")
TIMESTAMP_FORMAT = "%Y-%m-%d %H:%M:%S"


def read_authentication_events(csv_file):
    if not csv_file.exists():
        raise FileNotFoundError(
            f"{csv_file} was not found. Run generate_logs.py first."
        )

    with csv_file.open("r", newline="", encoding="utf-8") as file:
        reader = csv.DictReader(file)
        if not reader.fieldnames or not set(AUTH_FIELDS).issubset(reader.fieldnames):
            raise ValueError("Authentication CSV is missing required fields.")

        rows = []
        for row in reader:
            values = tuple(row[field] for field in AUTH_FIELDS)
            if any(value is None for value in values):
                raise ValueError(f"Incomplete authentication CSV row {reader.line_num}.")
            host = (row.get("host") or "").strip() or None
            if host and host.lower() != "unknown":
                try:
                    validate_timestamp(row["timestamp"])
                except ValueError as error:
                    raise ValueError(f"Invalid authentication CSV row {reader.line_num}: {error}") from error
            rows.append((*values, host))
    return rows


def require_sha256(value, field):
    if not isinstance(value, str) or not SHA256_PATTERN.fullmatch(value):
        raise ValueError(f"{field} must be a lowercase SHA-256 hexadecimal digest.")


def validate_timestamp(timestamp):
    try:
        if datetime.strptime(timestamp, TIMESTAMP_FORMAT).strftime(TIMESTAMP_FORMAT) != timestamp:
            raise ValueError
    except (TypeError, ValueError):
        raise ValueError("timestamp must be in UTC YYYY-MM-DD HH:MM:SS format.") from None


def validate_integrity_event(event):
    if not isinstance(event, dict) or set(event) != set(INTEGRITY_FIELDS):
        raise ValueError("Integrity event must contain exactly the required fields.")

    require_sha256(event["event_id"], "event_id")
    validate_timestamp(event["timestamp"])

    host = event["host"]
    if not isinstance(host, str) or not host.strip() or host != host.strip():
        raise ValueError("host must be a nonempty, normalized host identifier.")

    path = event["path"]
    if not isinstance(path, str) or not path or "\\" in path or "\x00" in path:
        raise ValueError("path must be a normalized relative POSIX file path.")
    relative = PurePosixPath(path)
    if (
        relative.is_absolute()
        or relative.as_posix() != path
        or not relative.parts
        or ".." in relative.parts
        or PureWindowsPath(path).drive
    ):
        raise ValueError("path must be a normalized relative POSIX file path.")

    change_type = event["change_type"]
    old_hash = event["previous_sha256"]
    new_hash = event["current_sha256"]
    if change_type == "NEW":
        if old_hash is not None:
            raise ValueError("NEW files must have a null previous_sha256.")
        require_sha256(new_hash, "current_sha256")
    elif change_type == "DELETED":
        require_sha256(old_hash, "previous_sha256")
        if new_hash is not None:
            raise ValueError("DELETED files must have a null current_sha256.")
    elif change_type == "MODIFIED":
        require_sha256(old_hash, "previous_sha256")
        require_sha256(new_hash, "current_sha256")
        if old_hash == new_hash:
            raise ValueError("MODIFIED files must have different hashes.")
    else:
        raise ValueError("change_type must be NEW, MODIFIED, or DELETED.")

    payload = {key: value for key, value in event.items() if key != "event_id"}
    serialized = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    if hashlib.sha256(serialized.encode("utf-8")).hexdigest() != event["event_id"]:
        raise ValueError("event_id does not match the canonical event payload.")

    return tuple(event[field] for field in INTEGRITY_FIELDS)


def read_integrity_events(event_file):
    if event_file is None:
        return []

    rows = []
    with Path(event_file).open("r", encoding="utf-8") as file:
        for line_number, line in enumerate(file, start=1):
            if not line.strip():
                continue
            try:
                rows.append(validate_integrity_event(json.loads(line)))
            except ValueError as error:
                raise ValueError(f"Invalid integrity event at line {line_number}: {error}") from error
    return rows


def build_database(*, auth_csv=CSV_FILE, database=DB_FILE, integrity_events=None, integrity_only=False):
    database = Path(database)
    if integrity_only and integrity_events is None:
        raise ValueError("Integrity-only import requires an integrity events file.")
    # Validate input files before opening or changing an existing database.
    auth_rows = [] if integrity_only else read_authentication_events(Path(auth_csv))
    integrity_rows = read_integrity_events(integrity_events)
    database.parent.mkdir(parents=True, exist_ok=True)

    with closing(sqlite3.connect(database)) as connection, connection:
        # An explicit transaction makes schema replacement and both imports atomic.
        connection.execute("BEGIN IMMEDIATE")
        if not integrity_only:
            connection.execute("DROP TABLE IF EXISTS security_events;")
        connection.execute(CREATE_TABLE)
        columns = {column[1] for column in connection.execute("PRAGMA table_info(security_events)")}
        if "host" not in columns:
            connection.execute("ALTER TABLE security_events ADD COLUMN host TEXT;")
        connection.execute(CREATE_INTEGRITY_TABLE)

        connection.executemany(
            """
            INSERT INTO security_events (
                timestamp, username, source_ip, country, event_type,
                status, device, attack_type, host
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
            """,
            auth_rows,
        )
        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS security_events_detection_idx
            ON security_events(status, source_ip, username, host, timestamp);
            """
        )
        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS file_integrity_host_time_idx
            ON file_integrity_events(host, timestamp);
            """
        )

        inserted = 0
        for row in integrity_rows:
            existing = connection.execute(
                """
                SELECT event_id, timestamp, host, path, change_type,
                       previous_sha256, current_sha256
                FROM file_integrity_events
                WHERE event_id = ?;
                """,
                (row[0],),
            ).fetchone()
            if existing is not None:
                if existing != row:
                    raise ValueError(f"Conflicting integrity event ID: {row[0]}")
                continue
            connection.execute(
                """
                INSERT INTO file_integrity_events (
                    event_id, timestamp, host, path, change_type,
                    previous_sha256, current_sha256
                ) VALUES (?, ?, ?, ?, ?, ?, ?);
                """,
                row,
            )
            inserted += 1

        auth_count = connection.execute("SELECT COUNT(*) FROM security_events;").fetchone()[0]
        integrity_count = connection.execute(
            "SELECT COUNT(*) FROM file_integrity_events;"
        ).fetchone()[0]

    if integrity_only:
        print(f"Retained {auth_count:,} authentication events in {database}")
    else:
        print(f"Loaded {auth_count:,} events into {database}")
    if integrity_events is not None:
        print(f"Imported {inserted:,} new integrity events ({integrity_count:,} total).")


def main(argv=None, *, cwd_defaults=False):
    parser = argparse.ArgumentParser(description="Build the AuthWatch database.")
    data_dir = Path.cwd() / "data" if cwd_defaults else ROOT / "data"
    parser.add_argument("--auth-csv", type=Path, default=data_dir / "authentication_logs.csv")
    parser.add_argument("--database", type=Path, default=data_dir / "authwatch.db")
    parser.add_argument(
        "--integrity-events", type=Path,
        help="Optional JSONL file of changed file events from the integrity scanner.",
    )
    parser.add_argument(
        "--integrity-only", action="store_true",
        help="Import integrity events without replacing authentication data.",
    )
    args = parser.parse_args(argv)
    try:
        build_database(
            auth_csv=args.auth_csv, database=args.database,
            integrity_events=args.integrity_events, integrity_only=args.integrity_only,
        )
    except (OSError, ValueError, sqlite3.Error) as error:
        parser.exit(1, f"Error: {error}\n")


if __name__ == "__main__":
    main()
