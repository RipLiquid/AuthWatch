"""Poll a trusted file baseline and export newly observed differences."""

import argparse
import hashlib
import json
import os
import re
import sqlite3
import stat
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

if __package__:
    from .init_db import build_database, validate_integrity_event
    from .integrity_checker import scan_integrity, _artifact_path, _regular_stat, _root_path, _write_atomic
else:
    from init_db import build_database, validate_integrity_event
    from integrity_checker import scan_integrity, _artifact_path, _regular_stat, _root_path, _write_atomic


STATE_VERSION = 1
STATE_NAME = "monitor-state.json"
LOCK_NAME = "monitor.lock"


def unlinked_regular_file(path):
    info = _regular_stat(path)
    if info.st_nlink != 1:
        raise ValueError(f"Monitor artifacts must be separate regular files: {path}")
    return info


@contextmanager
def monitor_lock(directory):
    """Use an operating-system lock that is released even after interruption."""
    path = directory / LOCK_NAME
    flags = os.O_RDWR | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        unlinked_regular_file(path)
        descriptor = os.open(path, flags)
    with os.fdopen(descriptor, "r+b") as stream:
        opened = os.fstat(stream.fileno())
        current = unlinked_regular_file(path)
        if (not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1
                or (opened.st_dev, opened.st_ino) != (current.st_dev, current.st_ino)):
            raise ValueError("Monitor lock path changed during opening")
        # Locking beyond EOF is supported on Windows and POSIX. Keep the
        # sentinel empty so acquiring a lock never changes an existing file.
        stream.seek(0)
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise ValueError("Another monitor is using this output directory") from None
        try:
            yield
        finally:
            stream.seek(0)
            if os.name == "nt":
                msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(stream.fileno(), fcntl.LOCK_UN)


def save_state(path, state):
    _write_atomic(path, json.dumps(state, indent=2, ensure_ascii=False) + "\n", replace=True)


def load_state(path, root, baseline):
    if not path.exists():
        return {"version": STATE_VERSION, "root": str(root), "baseline": str(baseline),
                "baseline_digest": None, "last_changes": {}, "next_scan": 1, "pending": None}
    unlinked_regular_file(path)
    with path.open(encoding="utf-8") as stream:
        state = json.load(stream)
    if (not isinstance(state, dict) or state.get("version") != STATE_VERSION
            or state.get("root") != str(root) or state.get("baseline") != str(baseline)
            or not isinstance(state.get("last_changes"), dict)
            or type(state.get("next_scan")) is not int or state["next_scan"] < 1
            or "pending" not in state or "baseline_digest" not in state):
        raise ValueError("Invalid monitor state or output directory belongs to another baseline")
    baseline_digest = state["baseline_digest"]
    if baseline_digest is not None and (not isinstance(baseline_digest, str)
            or not re.fullmatch(r"[0-9a-f]{64}", baseline_digest)):
        raise ValueError("Invalid monitor baseline digest")
    for signature in state["last_changes"].values():
        if (not isinstance(signature, list) or len(signature) != 3
                or signature[0] not in ("NEW", "MODIFIED", "DELETED")
                or any(value is not None and (not isinstance(value, str)
                       or not re.fullmatch(r"[0-9a-f]{64}", value)) for value in signature[1:])):
            raise ValueError("Invalid monitor change state")
    pending = state["pending"]
    if pending is not None and (not isinstance(pending, dict)
            or type(pending.get("sequence")) is not int
            or pending.get("sequence") != state["next_scan"] - 1
            or not isinstance(pending.get("events"), list)
            or "database" not in pending):
        raise ValueError("Invalid pending monitor scan")
    return state


def flush_pending(output_dir, state_path, state, database):
    pending = state["pending"]
    if pending is None:
        return None
    if pending["database"] != (str(database) if database is not None else None):
        raise ValueError("Pending scan must be retried with the same database option")
    target = output_dir / f"scan-{pending['sequence']:06d}.jsonl"
    if database is not None and target.resolve() == Path(database).resolve():
        raise ValueError("Database path cannot also be a monitor event export")
    for event in pending["events"]:
        validate_integrity_event(event)
    content = "".join(json.dumps(event, ensure_ascii=False) + "\n" for event in pending["events"])
    if target.exists():
        unlinked_regular_file(target)
        if target.read_text(encoding="utf-8") != content:
            raise ValueError(f"Existing scan export differs from pending scan: {target}")
    else:
        _write_atomic(target, content, replace=False)
    # The exact same event IDs are replayed after interruption. The database
    # importer deduplicates them and commits atomically.
    if database is not None:
        build_database(database=database, integrity_events=target, integrity_only=True)
    state["pending"] = None
    save_state(state_path, state)
    return target


def monitor_once(directory, baseline_file, output_dir, *, database=None, observed_at=None):
    root = _root_path(directory)
    baseline = _artifact_path(baseline_file, root)
    output_dir = Path(output_dir).resolve()
    if output_dir.is_relative_to(root) or baseline.is_relative_to(root):
        raise ValueError("Monitor output and trusted baseline must be outside the monitored directory")
    output_dir.mkdir(parents=True, exist_ok=True)
    state_path = output_dir / STATE_NAME
    if baseline in (state_path, output_dir / LOCK_NAME) or (
        baseline.parent == output_dir and re.fullmatch(r"scan-\d+\.jsonl", baseline.name)
    ):
        raise ValueError("Baseline path conflicts with monitor state or event exports")
    if database is not None:
        supplied_database = Path(database)
        try:
            unlinked_regular_file(supplied_database)
        except FileNotFoundError:
            pass
        database = supplied_database.resolve()
        if database.is_relative_to(root) or database in (baseline, state_path, output_dir / LOCK_NAME):
            raise ValueError("Database must be outside the monitored directory and separate from monitor state and baseline")
        if database.parent == output_dir and re.fullmatch(r"scan-\d+\.jsonl", database.name):
            raise ValueError("Database path conflicts with monitor event exports")

    with monitor_lock(output_dir):
        state = load_state(state_path, root, baseline)
        flush_pending(output_dir, state_path, state, database)
        digest = hashlib.sha256(baseline.read_bytes()).hexdigest()
        with tempfile.TemporaryDirectory(prefix="scan-", dir=output_dir) as temporary:
            scan = scan_integrity(root, baseline, Path(temporary) / "snapshot.jsonl", observed_at=observed_at)
        if hashlib.sha256(baseline.read_bytes()).hexdigest() != digest:
            raise ValueError("Baseline changed while the monitor was scanning")

        previous = state["last_changes"] if state["baseline_digest"] == digest else {}
        current = {}
        events = []
        for event in scan["events"]:
            signature = [event["change_type"], event["previous_sha256"], event["current_sha256"]]
            current[event["path"]] = signature
            if previous.get(event["path"]) != signature:
                events.append(event)

        # Persist the new state and pending output together before exporting it.
        # A failed export or import can be retried without losing the observation.
        sequence = state["next_scan"]
        state.update(baseline_digest=digest, last_changes=current, next_scan=sequence + 1,
                     pending={"sequence": sequence, "events": events,
                              "database": str(database) if database is not None else None})
        save_state(state_path, state)
        exported = flush_pending(output_dir, state_path, state, database)
        return {"scan": sequence, "summary": scan["summary"], "events": events, "output": str(exported)}


def run_monitor(directory, baseline, output_dir, *, interval_seconds=60, count=None, database=None):
    if interval_seconds < 1 or (count is not None and count < 1):
        raise ValueError("Interval and scan count must be positive")
    completed = 0
    while count is None or completed < count:
        result = monitor_once(directory, baseline, output_dir, database=database)
        completed += 1
        print(f"Scan {result['scan']}: {len(result['events'])} new observations; {result['summary']}", flush=True)
        for event in result["events"]:
            print(f"[{event['change_type']}] {event['path']}", flush=True)
        print(f"Events: {result['output']}", flush=True)
        if count is None or completed < count:
            time.sleep(interval_seconds)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--interval-seconds", type=int, default=60)
    parser.add_argument("--count", type=int, help="Number of scans; omit to continue until interrupted")
    parser.add_argument("--database", type=Path, help="Optionally import observations into this AuthWatch database")
    args = parser.parse_args(argv)
    try:
        run_monitor(args.directory, args.baseline, args.output_dir, interval_seconds=args.interval_seconds,
                    count=args.count, database=args.database)
    except KeyboardInterrupt:
        print("\nMonitor stopped.")
    except (OSError, ValueError, sqlite3.Error) as error:
        print(f"AuthWatch monitor: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
