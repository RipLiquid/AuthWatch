"""HashGuard file integrity monitoring for AuthWatch."""

import argparse
import hashlib
import json
import os
import re
import stat
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path, PureWindowsPath


TIMESTAMP_FORMAT = "%Y-%m-%d %H:%M:%S"
BASELINE_VERSION = 1


def _timestamp(value=None):
    if value is None:
        return datetime.now(timezone.utc).strftime(TIMESTAMP_FORMAT)
    if isinstance(value, datetime) and value.tzinfo is not None:
        return value.astimezone(timezone.utc).strftime(TIMESTAMP_FORMAT)
    if isinstance(value, str):
        parsed = datetime.strptime(value, TIMESTAMP_FORMAT)
        if parsed.strftime(TIMESTAMP_FORMAT) == value:
            return value
    raise ValueError("Timestamp must use YYYY-MM-DD HH:MM:SS in UTC")


def _safe_stat(path):
    info = path.lstat()
    attributes = getattr(info, "st_file_attributes", 0)
    if stat.S_ISLNK(info.st_mode) or attributes & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0):
        raise ValueError(f"Symbolic links and reparse points are unsupported: {path}")
    return info


def _file_signature(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)


def _file_version(info):
    return (*_file_signature(info), info.st_ctime_ns)


def _regular_stat(path):
    info = _safe_stat(path)
    if not stat.S_ISREG(info.st_mode):
        raise ValueError(f"Expected a regular file: {path}")
    return info


def calculate_hash(file_path):
    """Compute SHA-256 without reading symbolic links or nonregular files."""
    path = Path(file_path)
    before = _regular_stat(path)
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_NONBLOCK", 0)
    digest = hashlib.sha256()

    with os.fdopen(os.open(path, flags), "rb") as stream:
        opened = os.fstat(stream.fileno())
        # Windows path stat and descriptor stat can expose different ctime semantics.
        if not stat.S_ISREG(opened.st_mode) or _file_signature(opened) != _file_signature(before):
            raise OSError(f"File changed before it could be read: {path}")
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
        finished = os.fstat(stream.fileno())

    after = _regular_stat(path)
    if (_file_version(opened) != _file_version(finished) or _file_version(before) != _file_version(after)
            or _file_signature(finished) != _file_signature(after)):
        raise OSError(f"File changed during scan: {path}")
    return digest.hexdigest()


def _root_path(directory):
    root = Path(directory).expanduser()
    if not stat.S_ISDIR(_safe_stat(root).st_mode):
        raise ValueError(f"Expected a monitored directory: {root}")
    return root.resolve(strict=True)


def _relative_path(path):
    if (not isinstance(path, str) or not path or "\\" in path or "\x00" in path
            or PureWindowsPath(path).drive or any(part in ("", ".", "..") for part in path.split("/"))):
        raise ValueError(f"Invalid root-relative file path: {path!r}")
    return path


def scan_directory(directory):
    """Collect hashes by root-relative POSIX path, failing on incomplete scans."""
    root = _root_path(directory)
    files = {}

    def scan(folder):
        before = _safe_stat(folder)
        if not stat.S_ISDIR(before.st_mode):
            raise OSError(f"Directory changed during scan: {folder}")
        with os.scandir(folder) as entries:
            paths = sorted((Path(entry.path) for entry in entries), key=lambda path: path.name)
        for path in paths:
            info = _safe_stat(path)
            if stat.S_ISDIR(info.st_mode):
                scan(path)
            elif stat.S_ISREG(info.st_mode):
                files[_relative_path(path.relative_to(root).as_posix())] = calculate_hash(path)
            else:
                raise ValueError(f"Unsupported nonregular file: {path}")
        if _file_version(before) != _file_version(_safe_stat(folder)):
            raise OSError(f"Directory changed during scan: {folder}")

    scan(root)
    return dict(sorted(files.items()))


def _artifact_path(file_path, root):
    path = Path(file_path).expanduser()
    try:
        _regular_stat(path)
    except FileNotFoundError:
        pass
    path = path.resolve()
    if path.is_relative_to(root):
        raise ValueError("Baseline and scan output must be outside the monitored directory")
    return path


def _write_atomic(path, content, *, replace):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", newline="\n", dir=path.parent, delete=False
        ) as stream:
            temporary = Path(stream.name)
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        if replace:
            os.replace(temporary, path)
        else:
            # A hard link publishes the complete file and atomically refuses an existing destination.
            os.link(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _host(value):
    if not isinstance(value, str) or not value.strip() or not value.isprintable() or value != value.strip():
        raise ValueError("Host must be a nonblank printable identifier without surrounding spaces")
    return value


def create_baseline(directory, baseline_file, host, *, replace=False, observed_at=None):
    """Save a trusted snapshot explicitly, never overwriting one without permission."""
    root = _root_path(directory)
    destination = _artifact_path(baseline_file, root)
    if destination.exists() and not replace:
        raise FileExistsError(f"Baseline already exists: {destination}. Use --replace to refresh it deliberately.")
    baseline = {
        "schema_version": BASELINE_VERSION,
        "algorithm": "sha256",
        "created_at": _timestamp(observed_at),
        "host": _host(host),
        "root": str(root),
        "files": scan_directory(root),
    }
    _write_atomic(destination, json.dumps(baseline, ensure_ascii=False, indent=2, sort_keys=True) + "\n", replace=replace)
    return baseline


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate baseline key: {key!r}")
        result[key] = value
    return result


def _read_baseline(path, root):
    with path.open(encoding="utf-8") as stream:
        baseline = json.load(stream, object_pairs_hook=_unique_object)
    if (not isinstance(baseline, dict) or type(baseline.get("schema_version")) is not int
            or baseline["schema_version"] != BASELINE_VERSION or baseline.get("algorithm") != "sha256"
            or not isinstance(baseline.get("files"), dict)):
        raise ValueError("Unsupported or invalid integrity baseline")
    _host(baseline.get("host"))
    created_at = baseline.get("created_at")
    if not isinstance(created_at, str):
        raise ValueError("Baseline must include a UTC creation timestamp")
    _timestamp(created_at)
    saved_root = baseline.get("root")
    if not isinstance(saved_root, str) or Path(saved_root) != root:
        raise ValueError("Baseline belongs to a different monitored directory")
    for name, digest in baseline["files"].items():
        _relative_path(name)
        if not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest):
            raise ValueError(f"Invalid SHA-256 digest for baseline path: {name!r}")
    return baseline


def scan_integrity(directory, baseline_file, output_file, *, observed_at=None):
    """Compare current files with the baseline and write changed-file events as JSONL."""
    root = _root_path(directory)
    baseline_path = _artifact_path(baseline_file, root)
    output_path = _artifact_path(output_file, root)
    if baseline_path == output_path:
        raise ValueError("Baseline and scan output must be different files")
    baseline = _read_baseline(baseline_path, root)
    timestamp = _timestamp(observed_at)
    if timestamp < baseline["created_at"]:
        raise ValueError("Scan timestamp precedes baseline creation")

    previous_files = baseline["files"]
    current_files = scan_directory(root)
    summary = {"unchanged": 0, "modified": 0, "new": 0, "deleted": 0}
    events = []
    for path in sorted(previous_files.keys() | current_files.keys()):
        previous = previous_files.get(path)
        current = current_files.get(path)
        if previous == current:
            summary["unchanged"] += 1
            continue
        if previous is None:
            change_type = "NEW"
        elif current is None:
            change_type = "DELETED"
        else:
            change_type = "MODIFIED"
        summary[change_type.lower()] += 1
        event = {
            "timestamp": timestamp,
            "host": baseline["host"],
            "path": path,
            "change_type": change_type,
            "previous_sha256": previous,
            "current_sha256": current,
        }
        serialized = json.dumps(event, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        event["event_id"] = hashlib.sha256(serialized.encode("utf-8")).hexdigest()
        events.append(event)

    output = "".join(json.dumps(event, ensure_ascii=False) + "\n" for event in events)
    _write_atomic(output_path, output, replace=True)
    return {"summary": summary, "events": events}


def main(argv=None):
    parser = argparse.ArgumentParser(description="HashGuard file integrity monitoring")
    commands = parser.add_subparsers(dest="command", required=True)
    baseline = commands.add_parser("baseline", help="Create a trusted file baseline")
    scan = commands.add_parser("scan", help="Compare files with the trusted baseline")
    for command in (baseline, scan):
        command.add_argument("--directory", required=True, type=Path, help="Directory to monitor")
        command.add_argument("--baseline", required=True, type=Path, help="Baseline JSON outside the monitored directory")
        command.add_argument("--observed-at", help="Explicit UTC timestamp (YYYY-MM-DD HH:MM:SS)")
    baseline.add_argument("--host", required=True, help="Host identifier for this directory")
    baseline.add_argument("--replace", action="store_true", help="Explicitly replace an existing baseline")
    scan.add_argument("--output", required=True, type=Path, help="JSONL output outside the monitored directory")
    args = parser.parse_args(argv)
    try:
        if args.command == "baseline":
            result = create_baseline(args.directory, args.baseline, args.host, replace=args.replace, observed_at=args.observed_at)
            print(f"Baseline created for {result['host']}: {len(result['files']):,} files recorded")
        else:
            result = scan_integrity(args.directory, args.baseline, args.output, observed_at=args.observed_at)
            for event in result["events"]:
                print(f"[{event['change_type']}] {event['path']}")
            for state, count in result["summary"].items():
                print(f"{state.title()}: {count:,}")
    except (OSError, ValueError) as error:
        print(f"HashGuard: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
