import argparse
import hashlib
import json
import re
import sqlite3
import tempfile
from contextlib import closing
from dataclasses import asdict, dataclass
from importlib.resources import files
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DB_FILE = ROOT / "data" / "authwatch.db"
QUERY_FILE = ROOT / "sql" / "detection_queries.sql"
CORRELATION_WINDOW_MINUTES = 30
CORE_RULE_IDS = ("AUTH-001", "AUTH-002", "AUTH-003")
ADVANCED_RULE_IDS = ("AUTH-004", "AUTH-005", "AUTH-006", "AUTH-007")
MITRE_TECHNIQUES = {
    "AUTH-001": (("T1110.001", "Password Guessing"),),
    "AUTH-002": (("T1110.003", "Password Spraying"), ("T1110.004", "Credential Stuffing")),
    "AUTH-003": (("T1078", "Valid Accounts"),),
    "AUTH-004": (("T1110.003", "Password Spraying"),),
    "AUTH-005": (("T1110.001", "Password Guessing"),),
    "AUTH-006": (("T1078", "Valid Accounts"),),
    "AUTH-007": (("T1078", "Valid Accounts"),),
    "CORR-001": (("T1078", "Valid Accounts"),),
}


@dataclass(frozen=True)
class DetectionConfig:
    brute_force_window_minutes: int = 30
    brute_force_threshold: int = 5
    multi_account_window_minutes: int = 30
    multi_account_threshold: int = 5
    compromise_window_minutes: int = 30
    compromise_threshold: int = 5
    correlation_window_minutes: int = CORRELATION_WINDOW_MINUTES
    advanced: bool = False
    spray_window_minutes: int = 30
    spray_account_threshold: int = 5
    spray_max_attempts_per_account: int = 2
    distributed_window_minutes: int = 30
    distributed_failure_threshold: int = 5
    distributed_source_threshold: int = 3
    baseline_days: int = 30
    baseline_min_successes: int = 5

    def __post_init__(self):
        for name, value in asdict(self).items():
            if name == "advanced":
                if type(value) is not bool:
                    raise ValueError("advanced must be a boolean.")
            elif type(value) is not int or value <= 0:
                raise ValueError(f"{name} must be a positive integer.")

    def parameters(self, rule_id):
        if rule_id == "AUTH-004":
            return {
                "window_minutes": self.spray_window_minutes,
                "account_threshold": self.spray_account_threshold,
                "max_attempts_per_account": self.spray_max_attempts_per_account,
            }
        if rule_id == "AUTH-005":
            return {
                "window_minutes": self.distributed_window_minutes,
                "failure_threshold": self.distributed_failure_threshold,
                "source_threshold": self.distributed_source_threshold,
            }
        if rule_id in ("AUTH-006", "AUTH-007"):
            return {
                "baseline_days": self.baseline_days,
                "baseline_min_successes": self.baseline_min_successes,
            }
        prefix = {
            "AUTH-001": "brute_force",
            "AUTH-002": "multi_account",
            "AUTH-003": "compromise",
        }[rule_id]
        return {
            "window_minutes": getattr(self, f"{prefix}_window_minutes"),
            "threshold": getattr(self, f"{prefix}_threshold"),
        }


def add_config_arguments(parser):
    parser.add_argument("--window-minutes", type=int, help="Override all default authentication rolling windows.")
    for rule in ("brute-force", "multi-account", "compromise"):
        parser.add_argument(f"--{rule}-window-minutes", type=int)
        parser.add_argument(f"--{rule}-threshold", type=int)
    parser.add_argument("--correlation-window-minutes", type=int)
    parser.add_argument("--advanced", action="store_true", help="Enable password spray, distributed guessing and baseline anomaly rules.")
    for option in (
        "spray-window-minutes", "spray-account-threshold", "spray-max-attempts-per-account",
        "distributed-window-minutes", "distributed-failure-threshold", "distributed-source-threshold",
        "baseline-days", "baseline-min-successes",
    ):
        parser.add_argument(f"--{option}", type=int)


def config_from_args(args):
    options = asdict(DetectionConfig())
    for name in options:
        specific = getattr(args, name, None)
        if specific is not None:
            options[name] = specific
        elif name.endswith("_window_minutes") and name != "correlation_window_minutes":
            if args.window_minutes is not None:
                options[name] = args.window_minutes
    return DetectionConfig(**options)


# The public SQL catalog is the source of the runtime queries.
def load_queries():
    query_file = files("authwatch_sql").joinpath("detection_queries.sql") if __package__ == "authwatch" else QUERY_FILE
    parts = re.split(r"(?m)^-- query: (\S+)\s*$", query_file.read_text(encoding="utf-8"))
    return dict(zip(parts[1::2], parts[2::2]))


def make_finding(rule_id, source, severity, timestamp, host, evidence):
    finding = {
        "rule_id": rule_id,
        "source": source,
        "severity": severity,
        "timestamp": timestamp,
        "host": host,
        "evidence": evidence,
    }
    identity = json.dumps(finding, sort_keys=True, separators=(",", ":"))
    finding["finding_id"] = hashlib.sha256(identity.encode("utf-8")).hexdigest()
    finding["mitre_attack"] = [
        {"technique_id": technique_id, "name": name, "relationship": "potential"}
        for technique_id, name in MITRE_TECHNIQUES.get(rule_id, ())
    ]
    return finding


def run_detections(database=DB_FILE, *, config=None):
    config = config if config is not None else DetectionConfig()
    queries = load_queries()
    database = Path(database).resolve()
    with closing(sqlite3.connect(f"{database.as_uri()}?mode=ro", uri=True)) as connection:
        connection.row_factory = sqlite3.Row
        # Keep all findings and counts on the same snapshot during concurrent imports.
        connection.execute("BEGIN")
        columns = {column[1] for column in connection.execute("PRAGMA main.table_info(security_events)")}
        if not columns:
            raise ValueError("Authentication table not found. Run init_db.py first.")
        if "host" not in columns:
            # Keep existing authentication-only databases readable without changing them.
            connection.execute(
                """
                CREATE TEMP VIEW security_events AS
                SELECT *, NULL AS host FROM main.security_events;
                """
            )

        total_events = connection.execute(queries["total_events"]).fetchone()[0]
        findings = []

        for rule_id in CORE_RULE_IDS:
            parameters = config.parameters(rule_id)
            for record in connection.execute(queries[rule_id], parameters):
                evidence = dict(record)
                host = evidence.pop("host")
                timestamp = evidence["window_end"]
                evidence["threshold"] = parameters["threshold"]
                if rule_id == "AUTH-003":
                    evidence["successful_logins"] = evidence["successful_logins"].split(",")
                severity = "high" if rule_id == "AUTH-003" else "medium"
                findings.append(
                    make_finding(rule_id, "authentication", severity, timestamp, host, evidence)
                )

        if config.advanced:
            for rule_id in ADVANCED_RULE_IDS:
                parameters = config.parameters(rule_id)
                for record in connection.execute(queries[rule_id], parameters):
                    evidence = dict(record)
                    host = evidence.pop("host")
                    if rule_id in ("AUTH-004", "AUTH-005"):
                        timestamp = evidence["window_end"]
                        evidence.update(parameters)
                        if rule_id == "AUTH-004":
                            evidence["interpretation"] = "A low number of failures per account across many accounts suggests possible password spraying; attempted passwords are not observed."
                        else:
                            evidence["source_ips"] = sorted(json.loads(evidence["source_ips"]))
                            evidence["interpretation"] = "Multiple sources targeted the same reported account and host within the rolling window."
                    else:
                        timestamp = evidence.pop("timestamp")
                        evidence.update(parameters)
                        evidence["prior_values"] = json.loads(evidence["prior_values"])
                        if rule_id == "AUTH-006":
                            evidence["interpretation"] = "The reported country was absent from the account's prior known successful-login history."
                        else:
                            evidence["interpretation"] = "The reported device identifier was absent from prior known successful-login history; it does not establish physical device identity."
                    findings.append(make_finding(rule_id, "authentication", "medium", timestamp, host, evidence))

        integrity_table = connection.execute(
            """
            SELECT 1 FROM main.sqlite_master
            WHERE type = 'table' AND name = 'file_integrity_events';
            """
        ).fetchone()

        integrity_findings = {}
        if integrity_table:
            for record in connection.execute(queries["FIM-001"]):
                evidence = dict(record)
                timestamp = evidence.pop("timestamp")
                host = evidence.pop("host")
                finding = make_finding("FIM-001", "file_integrity", "medium", timestamp, host, evidence)
                integrity_findings[evidence["event_id"]] = finding
                findings.append(finding)

            compromise_findings = [finding for finding in findings if finding["rule_id"] == "AUTH-003"]
            for compromise in compromise_findings:
                matches = {}
                # Qualifying successes are ordered. Prefer the latest earlier login
                # for each observed change to avoid repeating the same correlation.
                for login in compromise["evidence"]["successful_logins"]:
                    params = {
                        "host": compromise["host"],
                        "successful_login": login,
                        "window_minutes": config.correlation_window_minutes,
                    }
                    for record in connection.execute(queries["CORR-001"], params):
                        matches[record["event_id"]] = (login, record)

                for login, record in sorted(matches.values(), key=lambda item: (item[1]["timestamp"], item[1]["event_id"])):
                    integrity = integrity_findings[record["event_id"]]
                    evidence = {
                        "authentication_finding_id": compromise["finding_id"],
                        "integrity_finding_id": integrity["finding_id"],
                        "username": compromise["evidence"]["username"],
                        "source_ip": compromise["evidence"]["source_ip"],
                        "successful_login": login,
                        "file_change_observed_at": integrity["timestamp"],
                        **integrity["evidence"],
                        "elapsed_seconds": record["elapsed_seconds"],
                        "window_minutes": config.correlation_window_minutes,
                        "interpretation": (
                            "A baseline difference was observed on the same host after a suspicious login. "
                            "The scan timestamp does not establish when the change occurred or its cause."
                        ),
                    }
                    findings.append(
                        make_finding(
                            "CORR-001", "correlation", "high", integrity["timestamp"],
                            compromise["host"], evidence,
                        )
                    )

    return {
        "total_authentication_events": total_events,
        "total_integrity_events": len(integrity_findings),
        "correlation_window_minutes": config.correlation_window_minutes,
        "detection_config": asdict(config),
        "findings": findings,
    }


def print_report(report):
    print("\n=== AUTHWATCH SECURITY ANALYSIS ===")
    print(f"\nTotal authentication events: {report['total_authentication_events']:,}")

    print("\n=== POSSIBLE BRUTE-FORCE ATTACKS ===")
    for finding in report["findings"]:
        if finding["rule_id"] == "AUTH-001":
            evidence = finding["evidence"]
            print(
                f"Time: {evidence['window_end']} | IP: {evidence['source_ip']} | "
                f"User: {evidence['username']} | Failed Attempts: {evidence['failed_attempts']}"
                f" | Host: {finding['host'] or 'unknown'}"
            )

    print("\n=== POSSIBLE CREDENTIAL-STUFFING ATTACKS ===")
    for finding in report["findings"]:
        if finding["rule_id"] == "AUTH-002":
            evidence = finding["evidence"]
            print(
                f"Time: {evidence['window_end']} | IP: {evidence['source_ip']} | "
                f"Accounts Targeted: {evidence['targeted_accounts']} | Failed Attempts: {evidence['failed_attempts']}"
                f" | Host: {finding['host'] or 'unknown'}"
            )

    print("\n=== POSSIBLE ACCOUNT COMPROMISE ===")
    for finding in report["findings"]:
        if finding["rule_id"] == "AUTH-003":
            evidence = finding["evidence"]
            print(
                f"IP: {evidence['source_ip']} | User: {evidence['username']} | "
                f"Failed Attempts: {evidence['failed_attempts']} | Last Failure: {evidence['last_failure']} | "
                f"Successful Login: {evidence['successful_login']} | Host: {finding['host'] or 'unknown'}"
            )

    if report["detection_config"]["advanced"]:
        headings = {
            "AUTH-004": "SUSPECTED PASSWORD SPRAYING",
            "AUTH-005": "POSSIBLE DISTRIBUTED GUESSING",
            "AUTH-006": "UNUSUAL LOGIN COUNTRY",
            "AUTH-007": "UNFAMILIAR REPORTED DEVICE",
        }
        for rule_id, title in headings.items():
            print(f"\n=== {title} ===")
            for finding in report["findings"]:
                if finding["rule_id"] != rule_id:
                    continue
                evidence = finding["evidence"]
                context = f"Time: {finding['timestamp']} | Host: {finding['host'] or 'unknown'}"
                if rule_id == "AUTH-004":
                    details = f"IP: {evidence['source_ip']} | Accounts: {evidence['targeted_accounts']} | Failures: {evidence['failed_attempts']}"
                elif rule_id == "AUTH-005":
                    details = f"User: {evidence['username']} | Source IPs: {evidence['distinct_sources']} | Failures: {evidence['failed_attempts']}"
                else:
                    field = "country" if rule_id == "AUTH-006" else "device"
                    details = f"User: {evidence['username']} | Reported {field}: {evidence[field]} | Prior known successes: {evidence['prior_known_successes']}"
                print(f"{context} | {details}")

    if report["total_integrity_events"]:
        print(f"\nTotal file integrity events: {report['total_integrity_events']:,}")
        print("\n=== FILE INTEGRITY CHANGES ===")
        for finding in report["findings"]:
            if finding["rule_id"] == "FIM-001":
                evidence = finding["evidence"]
                print(
                    f"[{evidence['change_type']}] {evidence['path']} | "
                    f"Host: {finding['host']} | Time: {finding['timestamp']}"
                )

        print("\n=== CORRELATED AUTHENTICATION AND FILE INTEGRITY FINDINGS ===")
        for finding in report["findings"]:
            if finding["rule_id"] == "CORR-001":
                evidence = finding["evidence"]
                print(
                    f"Host: {finding['host']} | User: {evidence['username']} | "
                    f"Login: {evidence['successful_login']} | "
                    f"[{evidence['change_type']}] {evidence['path']} | "
                    f"Elapsed: {evidence['elapsed_seconds']} seconds | Severity: {finding['severity']}"
                )
        print("File change timestamps reflect scan observations, which do not establish when the change occurred or its cause.")


def main(argv=None, *, cwd_defaults=False):
    parser = argparse.ArgumentParser(description="Run authentication and file integrity detections.")
    parser.add_argument("--database", type=Path, default=Path.cwd() / "data/authwatch.db" if cwd_defaults else DB_FILE)
    parser.add_argument("--json", action="store_true", help="Print the structured report as JSON.")
    parser.add_argument("--output", type=Path, help="Write a copy of the JSON report to a file.")
    add_config_arguments(parser)
    args = parser.parse_args(argv)

    try:
        report = run_detections(args.database, config=config_from_args(args))
        payload = json.dumps(report, indent=2)
        if args.output:
            if args.output.resolve() == args.database.resolve():
                raise ValueError("Report output must not replace the database.")
            args.output.parent.mkdir(parents=True, exist_ok=True)
            temporary = None
            try:
                with tempfile.NamedTemporaryFile(
                    mode="w", encoding="utf-8", dir=args.output.parent, delete=False,
                ) as file:
                    temporary = Path(file.name)
                    file.write(payload + "\n")
                temporary.replace(args.output)
            finally:
                if temporary is not None:
                    temporary.unlink(missing_ok=True)
        if args.json:
            print(payload)
        else:
            print_report(report)
    except (OSError, ValueError, sqlite3.Error) as error:
        parser.exit(1, f"Error: {error}\n")


if __name__ == "__main__":
    main()
