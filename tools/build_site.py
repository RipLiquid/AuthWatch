"""Build the public, offline SOC Explorer from a fresh synthetic demo only."""

import argparse
import csv
import hashlib
import ipaddress
import json
import re
import stat
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta
from pathlib import Path, PurePosixPath, PureWindowsPath


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUTPUT = ROOT / "site-dist"
AUTH_FIELDS = (
    "timestamp", "username", "source_ip", "country", "event_type",
    "status", "device", "attack_type", "host",
)
ASSETS = ("index.html", "styles.css", "app.js")
FONT_ASSETS = (
    "fonts/space-grotesk.woff2", "fonts/space-grotesk-OFL.txt",
    "fonts/manrope.woff2", "fonts/manrope-OFL.txt",
)
PUBLIC_DIRECTORIES = frozenset({"downloads", "fonts"})
PUBLIC_FILES = frozenset({
    *ASSETS, *FONT_ASSETS, "data.js", ".nojekyll", "manifest.json",
    "downloads/authentication_logs.csv",
    "downloads/integrity_events.jsonl",
    "downloads/findings.json",
})
SYNTHETIC_NETWORKS = tuple(map(ipaddress.ip_network, (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",
)))
TIMESTAMP_FORMAT = "%Y-%m-%d %H:%M:%S"
SHA256 = re.compile(r"[0-9a-f]{64}")
SYNTHETIC_HOST = re.compile(r"auth-(?:server|advanced)-[0-9]+")
BASELINE_CONTEXT_LIMIT = 5
RULE_SOURCES = {
    "AUTH-001": "authentication", "AUTH-002": "authentication",
    "AUTH-003": "authentication", "AUTH-004": "authentication",
    "AUTH-005": "authentication", "AUTH-006": "authentication",
    "AUTH-007": "authentication", "FIM-001": "file_integrity",
    "CORR-001": "correlation",
}
BASELINE_FIELDS = {"AUTH-006": "country", "AUTH-007": "device"}
EVIDENCE_FIELDS = frozenset({
    "hour_bucket", "host", "source_ip", "username", "failed_attempts",
    "targeted_accounts", "first_failure", "last_failure", "successful_login",
    "successful_logins", "window_start", "window_end", "episode_start",
    "episode_end", "window_minutes", "threshold", "event_id", "path", "change_type",
    "previous_sha256", "current_sha256", "authentication_finding_id",
    "integrity_finding_id", "file_change_observed_at", "elapsed_seconds",
    "interpretation", "account_threshold", "max_attempts_per_account",
    "observed_max_attempts_per_account", "distinct_sources", "source_ips",
    "failure_threshold", "source_threshold", "country", "device",
    "prior_known_successes", "last_known_success", "baseline_start",
    "prior_values", "baseline_days", "baseline_min_successes",
})


def require(condition, message):
    if not condition:
        raise ValueError(message)


def utc(value):
    parsed = datetime.strptime(value, TIMESTAMP_FORMAT)
    require(parsed.strftime(TIMESTAMP_FORMAT) == value, "Noncanonical synthetic timestamp")
    return parsed


def synthetic_ip(value):
    address = ipaddress.ip_address(value)
    require(any(address in network for network in SYNTHETIC_NETWORKS), "Unexpected non-lab IP address")


def relative_file(value):
    path = PurePosixPath(value)
    require(value and "\\" not in value and not path.is_absolute()
            and path.as_posix() == value and path.parts and ".." not in path.parts
            and not PureWindowsPath(value).drive and value.isprintable(),
            "Unexpected non-relative file path in synthetic evidence")


def read_authentication(path):
    with path.open(encoding="utf-8", newline="") as stream:
        reader = csv.DictReader(stream)
        require(reader.fieldnames and set(AUTH_FIELDS).issubset(reader.fieldnames),
                "Synthetic authentication schema changed")
        rows = []
        for row in reader:
            values = {field: row[field] for field in AUTH_FIELDS}
            require(all(isinstance(value, str) and value.isprintable() and value
                        for value in values.values()), "Invalid synthetic authentication field")
            utc(values["timestamp"])
            synthetic_ip(values["source_ip"])
            require(SYNTHETIC_HOST.fullmatch(values["host"]), "Unexpected non-lab host")
            require(values["status"] in {"failed", "success"}, "Invalid synthetic authentication status")
            rows.append(values)
    require(rows, "Synthetic authentication output is empty")
    return rows


def read_integrity(path):
    events = []
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            event = json.loads(line)
            require(set(event) == {"event_id", "timestamp", "host", "path", "change_type",
                                   "previous_sha256", "current_sha256"}, "Integrity event schema changed")
            require(SHA256.fullmatch(event["event_id"]), "Invalid integrity event identifier")
            utc(event["timestamp"])
            require(SYNTHETIC_HOST.fullmatch(event["host"]), "Unexpected non-lab host")
            relative_file(event["path"])
            require(event["change_type"] in {"MODIFIED", "NEW", "DELETED"}, "Unexpected file change type")
            for field in ("previous_sha256", "current_sha256"):
                require(event[field] is None or SHA256.fullmatch(event[field]), "Invalid integrity digest")
            events.append(event)
    return events


def read_report(path, auth, integrity):
    report = json.loads(path.read_text(encoding="utf-8"))
    require(report["total_authentication_events"] == len(auth), "Authentication count mismatch")
    require(report["total_integrity_events"] == len(integrity), "Integrity count mismatch")
    require(set(report) <= {"total_authentication_events", "total_integrity_events",
                            "correlation_window_minutes", "detection_config", "findings"},
            "Unexpected report metadata")
    require(all(type(value) is bool if key == "advanced" else type(value) is int and value > 0
                for key, value in report.get("detection_config", {}).items()),
            "Unexpected detection configuration")
    finding_ids = set()
    for finding in report["findings"]:
        fields = {"finding_id", "rule_id", "source", "severity", "timestamp", "host", "evidence"}
        require(fields <= set(finding) <= fields | {"mitre_attack"}, "Finding schema changed")
        require(SHA256.fullmatch(finding["finding_id"]) and finding["finding_id"] not in finding_ids,
                "Duplicate or invalid finding ID")
        finding_ids.add(finding["finding_id"])
        require(RULE_SOURCES.get(finding["rule_id"]) == finding["source"], "Unexpected detection rule")
        require(finding["severity"] in {"low", "medium", "high", "critical"}, "Unexpected severity")
        utc(finding["timestamp"])
        require(SYNTHETIC_HOST.fullmatch(finding["host"]), "Unexpected non-lab finding host")
        evidence = finding["evidence"]
        require(set(evidence) <= EVIDENCE_FIELDS, "Unexpected evidence fields")
        if "path" in evidence:
            relative_file(evidence["path"])
        if "source_ip" in evidence:
            synthetic_ip(evidence["source_ip"])
        for source in evidence.get("source_ips", []):
            synthetic_ip(source)
        for technique in finding.get("mitre_attack", []):
            require(set(technique) == {"technique_id", "name", "relationship"}
                    and re.fullmatch(r"T[0-9]{4}(?:\.[0-9]{3})?", technique["technique_id"])
                    and isinstance(technique["name"], str) and technique["name"].isprintable()
                    and technique["relationship"] == "potential", "Unexpected ATT&CK metadata")
    for finding in report["findings"]:
        if finding["source"] == "correlation":
            evidence = finding["evidence"]
            require(evidence["authentication_finding_id"] in finding_ids
                    and evidence["integrity_finding_id"] in finding_ids, "Missing correlated finding")
    return report


def time_bounds(evidence, timestamp):
    if "episode_start" in evidence or "first_failure" in evidence:
        start = evidence.get("episode_start") or evidence.get("first_failure")
        end = evidence.get("episode_end") or evidence.get("window_end") or timestamp
        return utc(start), utc(max(end, timestamp))
    start = utc(evidence.get("hour_bucket") or timestamp)
    return start, start + timedelta(hours=1) - timedelta(seconds=1)


def investigation_events(auth, integrity, findings):
    """Keep actual finding events and explicitly bounded, prior-success context."""
    auth_findings = []
    baseline_findings = []
    for finding in findings:
        if finding["source"] == "authentication":
            evidence = finding["evidence"]
            field = BASELINE_FIELDS.get(finding["rule_id"])
            if field:
                baseline_findings.append((finding, evidence, field, deque(maxlen=BASELINE_CONTEXT_LIMIT)))
            else:
                start, end = time_bounds(evidence, finding["timestamp"])
                sources = set(evidence.get("source_ips", [evidence.get("source_ip")]))
                auth_findings.append((finding, evidence, start, end, sources))

    events_by_number = {}

    def event_record(number, row):
        return events_by_number.setdefault(number, {
            **{field: row[field] for field in AUTH_FIELDS if field != "attack_type"},
            "event_id": f"auth-{number}", "kind": "authentication",
            "finding_ids": [], "context_finding_ids": [],
        })

    for number, row in sorted(enumerate(auth, start=1), key=lambda item: item[1]["timestamp"]):
        event_time = utc(row["timestamp"])
        linked = []
        for finding, evidence, start, end, sources in auth_findings:
            if (row["host"] == finding["host"] and row["source_ip"] in sources
                    and start <= event_time <= end
                    and ("username" not in evidence or row["username"] == evidence["username"])
                    and (finding["rule_id"] == "AUTH-003" or row["status"] == "failed")):
                linked.append(finding["finding_id"])
        for finding, evidence, field, prior in baseline_findings:
            if (row["host"] != finding["host"] or row["username"] != evidence["username"]
                    or row["status"] != "success"):
                continue
            value = row[field].strip().lower()
            if (row["timestamp"] == finding["timestamp"] and row["source_ip"] == evidence["source_ip"]
                    and value == evidence[field].strip().lower()):
                linked.append(finding["finding_id"])
            elif (evidence["baseline_start"] <= row["timestamp"] < finding["timestamp"]
                  and value in evidence["prior_values"]):
                prior.append((number, row))
        if linked:
            event_record(number, row)["finding_ids"].extend(linked)
    for finding, _, _, prior in baseline_findings:
        for number, row in prior:
            event_record(number, row)["context_finding_ids"].append(finding["finding_id"])
    events = list(events_by_number.values())
    for event in integrity:
        linked = [finding["finding_id"] for finding in findings if finding["source"] == "file_integrity"
                  and finding["evidence"]["event_id"] == event["event_id"]]
        events.append({**event, "kind": "file_integrity", "finding_ids": linked, "context_finding_ids": []})
    return sorted(events, key=lambda event: (event["timestamp"], event["event_id"]))


def create_payload(auth, integrity, report):
    daily = defaultdict(Counter)
    sources = Counter()
    for row in auth:
        daily[row["timestamp"][:10]][row["status"]] += 1
        if row["status"] == "failed":
            sources[row["source_ip"]] += 1
    start = min(row["timestamp"] for row in auth)
    end = max(row["timestamp"] for row in auth)
    trends = []
    date = utc(start).date()
    while date <= utc(end).date():
        day = date.isoformat()
        trends.append({"date": day, "successful": daily[day]["success"], "failed": daily[day]["failed"]})
        date += timedelta(days=1)
    return {
        "schema_version": 1,
        "dataset": {"start": start, "end": end, "synthetic": True,
                    "profile": "advanced" if report.get("detection_config", {}).get("advanced") else "classic"},
        "overview": {
            "authentication_events": len(auth),
            "successful": sum(row["status"] == "success" for row in auth),
            "failed": sum(sources.values()),
            "integrity_events": len(integrity),
            "findings": len(report["findings"]),
            "hosts": len({row["host"] for row in auth}),
            "integrity_hosts": len({event["host"] for event in integrity}),
            "daily": trends,
            "failure_sources": [{"source_ip": ip, "failed": count}
                                for ip, count in sorted(sources.items(), key=lambda item: (-item[1], item[0]))],
        },
        "correlation_window_minutes": report["correlation_window_minutes"],
        "detection_config": report.get("detection_config", {}),
        "findings": report["findings"],
        "events": investigation_events(auth, integrity, report["findings"]),
    }


def write_json(path, data):
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")


def verify_destination(directory):
    def linked(path):
        if path.is_symlink():
            return True
        if path.exists():
            return bool(getattr(path.lstat(), "st_file_attributes", 0)
                        & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0))
        return False

    require(not linked(directory), "Build destination must be a regular directory")
    if directory.exists():
        require(directory.is_dir(), "Build destination must be a directory")
        for path in directory.rglob("*"):
            require(not linked(path), "Build destination must not contain symbolic links or reparse points")
            relative = path.relative_to(directory).as_posix()
            if path.is_dir():
                require(relative in PUBLIC_DIRECTORIES, f"Unexpected directory in build destination: {relative}")
            else:
                require(relative in PUBLIC_FILES, f"Unexpected file in build destination: {relative}")


def build_site(output_dir=DEFAULT_OUTPUT, *, advanced=True):
    destination = Path(output_dir).absolute()
    verify_destination(destination)
    for source_dir in ("web", "src", "sql", "docs", "tests", "tools", ".github", ".git"):
        require(not destination.resolve().is_relative_to(ROOT / source_dir),
                "Build destination must be separate from repository source directories")
    require(destination.resolve() != ROOT, "Build destination must be separate from the repository root")
    destination.parent.mkdir(parents=True, exist_ok=True)
    # Generate inside disposable storage; neither local data/ nor caller-selected
    # telemetry can enter the published artifact.
    with tempfile.TemporaryDirectory(prefix="authwatch-demo-") as temporary:
        demo = Path(temporary)
        command = [sys.executable, str(ROOT / "src" / "demo_integrated.py"), "--output-dir", str(demo)]
        if advanced:
            command.append("--advanced")
        result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
        if result.returncode:
            raise RuntimeError(f"Synthetic demo failed:\n{result.stdout}\n{result.stderr}")
        auth = read_authentication(demo / "authentication_logs.csv")
        integrity = read_integrity(demo / "integrity_events.jsonl")
        report = read_report(demo / "findings.json", auth, integrity)
        require(report.get("detection_config", {}).get("advanced", False) == advanced,
                "Generated report profile does not match requested profile")
        payload = create_payload(auth, integrity, report)

        with tempfile.TemporaryDirectory(prefix="authwatch-site-", dir=destination.parent) as staged:
            stage = Path(staged)
            downloads = stage / "downloads"
            downloads.mkdir()
            for name in ASSETS:
                source = (ROOT / "web" / name).read_text(encoding="utf-8")
                (stage / name).write_text(source, encoding="utf-8", newline="\n")
            (stage / "fonts").mkdir()
            for name in FONT_ASSETS:
                source = ROOT / "web" / name
                if source.suffix == ".woff2":
                    (stage / name).write_bytes(source.read_bytes())
                else:
                    (stage / name).write_text(source.read_text(encoding="utf-8"), encoding="utf-8", newline="\n")
            (stage / ".nojekyll").write_bytes(b"")
            encoded = json.dumps(payload, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
            encoded = encoded.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
            (stage / "data.js").write_text("window.AUTHWATCH_DATA = " + encoded + ";\n",
                                           encoding="utf-8", newline="\n")
            with (downloads / "authentication_logs.csv").open("w", encoding="utf-8", newline="") as stream:
                writer = csv.DictWriter(stream, fieldnames=AUTH_FIELDS, lineterminator="\n")
                writer.writeheader()
                writer.writerows(auth)
            (downloads / "integrity_events.jsonl").write_text(
                "".join(json.dumps(event, sort_keys=True) + "\n" for event in integrity),
                encoding="utf-8", newline="\n",
            )
            write_json(downloads / "findings.json", report)
            manifest = {
                "schema_version": 1, "synthetic": True, "profile": payload["dataset"]["profile"],
                "files": {name: hashlib.sha256((stage / name).read_bytes()).hexdigest()
                          for name in sorted(PUBLIC_FILES - {"manifest.json"})},
            }
            write_json(stage / "manifest.json", manifest)

            verify_destination(destination)
            destination.mkdir(exist_ok=True)
            for directory in PUBLIC_DIRECTORIES:
                (destination / directory).mkdir(exist_ok=True)
            for name in sorted(PUBLIC_FILES):
                (stage / name).replace(destination / name)
    print(f"Built synthetic SOC Explorer: {destination}")
    return destination


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", "--output-dir", type=Path, default=DEFAULT_OUTPUT)
    profile = parser.add_mutually_exclusive_group()
    profile.add_argument("--advanced", dest="advanced", action="store_true", help="Build advanced synthetic dataset (default)")
    profile.add_argument("--classic", dest="advanced", action="store_false", help="Build the original synthetic dataset")
    parser.set_defaults(advanced=True)
    args = parser.parse_args()
    try:
        build_site(args.output, advanced=args.advanced)
    except (OSError, ValueError, RuntimeError, KeyError, TypeError) as error:
        parser.exit(1, f"Site build failed: {error}\n")


if __name__ == "__main__":
    main()
