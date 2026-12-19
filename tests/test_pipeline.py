import csv
import hashlib
import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from src.generate_logs import generate_logs
from src.init_db import AUTH_FIELDS, build_database
from src.run_detections import run_detections


ROOT = Path(__file__).resolve().parents[1]
DB_FILE = ROOT / "data" / "authwatch.db"


class TestAuthWatchPipeline(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        subprocess.run(
            [sys.executable, "src/generate_logs.py"],
            cwd=ROOT,
            check=True
        )

        subprocess.run(
            [sys.executable, "src/init_db.py"],
            cwd=ROOT,
            check=True
        )

    def test_total_event_count(self):
        with sqlite3.connect(DB_FILE) as connection:
            count = connection.execute(
                "SELECT COUNT(*) FROM security_events;"
            ).fetchone()[0]

        self.assertEqual(count, 50064)

    def test_brute_force_detection(self):
        with sqlite3.connect(DB_FILE) as connection:
            result = connection.execute("""
                SELECT
                    source_ip,
                    username,
                    COUNT(*) AS failed_attempts
                FROM security_events
                WHERE status = 'failed'
                  AND timestamp >= '2026-08-12 02:00:00'
                  AND timestamp < '2026-08-12 03:00:00'
                GROUP BY source_ip, username
                HAVING COUNT(*) >= 5
                ORDER BY failed_attempts DESC
                LIMIT 1;
            """).fetchone()

        self.assertIsNotNone(result)
        self.assertEqual(result[0], "198.51.100.41")
        self.assertEqual(result[1], "admin")
        self.assertEqual(result[2], 30)

    def test_credential_stuffing_detection(self):
        with sqlite3.connect(DB_FILE) as connection:
            result = connection.execute("""
                SELECT
                    source_ip,
                    COUNT(DISTINCT username) AS targeted_accounts,
                    COUNT(*) AS failed_attempts
                FROM security_events
                WHERE status = 'failed'
                  AND timestamp >= '2026-08-15 03:00:00'
                  AND timestamp < '2026-08-15 04:00:00'
                GROUP BY source_ip
                HAVING COUNT(DISTINCT username) >= 5
                ORDER BY targeted_accounts DESC
                LIMIT 1;
            """).fetchone()

        self.assertIsNotNone(result)
        self.assertEqual(result[0], "203.0.113.80")
        self.assertEqual(result[1], 10)
        self.assertEqual(result[2], 30)

    def test_account_compromise_sequence(self):
        with sqlite3.connect(DB_FILE) as connection:
            result = connection.execute("""
                SELECT COUNT(*)
                FROM security_events
                WHERE source_ip = '198.51.100.41'
                  AND username = 'admin'
                  AND status = 'success'
                  AND timestamp = '2026-08-12 02:19:05';
            """).fetchone()[0]

        self.assertEqual(result, 1)


class TestIntegratedDetections(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.fixture_dir = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.fixture_dir.cleanup)
        cls.auth_csv = Path(cls.fixture_dir.name) / "authentication.csv"
        generate_logs(output=cls.auth_csv)

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.work = Path(self.temp_dir.name)
        self.database = self.work / "authwatch.db"
        self.events_file = self.work / "integrity.jsonl"

    def event(self, name, timestamp, host="auth-server-01"):
        payload = {
            "timestamp": timestamp,
            "host": host,
            "path": f"config/{name}.conf",
            "change_type": "MODIFIED",
            "previous_sha256": "1" * 64,
            "current_sha256": "2" * 64,
        }
        return self.sign_event(payload)

    def sign_event(self, event):
        payload = {key: value for key, value in event.items() if key != "event_id"}
        serialized = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        return {**payload, "event_id": hashlib.sha256(serialized.encode("utf-8")).hexdigest()}

    def write_events(self, events):
        self.events_file.write_text(
            "".join(json.dumps(event) + "\n" for event in events), encoding="utf-8"
        )

    def build(self, *, integrity=False, auth_csv=None):
        build_database(
            auth_csv=auth_csv or self.auth_csv,
            database=self.database,
            integrity_events=self.events_file if integrity else None,
        )

    def write_auth_fixture(self, events, *, include_host=True):
        auth_csv = self.work / "custom_auth.csv"
        fields = (*AUTH_FIELDS, "host") if include_host else AUTH_FIELDS
        with auth_csv.open("w", newline="", encoding="utf-8") as file:
            writer = csv.DictWriter(file, fieldnames=fields)
            writer.writeheader()
            for timestamp, status, host in events:
                row = {
                    "timestamp": timestamp, "username": "admin", "source_ip": "192.0.2.10",
                    "country": "Canada", "event_type": "login", "status": status,
                    "device": "linux", "attack_type": "normal",
                }
                if include_host:
                    row["host"] = host
                writer.writerow(row)
        return auth_csv

    def test_authentication_only_report(self):
        self.build()
        output = self.work / "report.json"
        result = subprocess.run(
            [sys.executable, str(ROOT / "src/run_detections.py"), "--database", str(self.database),
             "--json", "--output", str(output)],
            cwd=self.work, check=True, capture_output=True, text=True,
        )
        report = json.loads(result.stdout)
        self.assertEqual(report, json.loads(output.read_text(encoding="utf-8")))
        self.assertEqual(report["total_authentication_events"], 50064)
        self.assertEqual(report["total_integrity_events"], 0)
        self.assertEqual(len(report["findings"]), 3)
        findings = {finding["rule_id"]: finding for finding in report["findings"]}
        self.assertEqual(set(findings), {"AUTH-001", "AUTH-002", "AUTH-003"})
        self.assertEqual(findings["AUTH-001"]["evidence"]["failed_attempts"], 30)
        self.assertEqual(findings["AUTH-002"]["evidence"]["targeted_accounts"], 10)
        self.assertEqual(findings["AUTH-003"]["timestamp"], "2026-08-12 02:19:05")
        self.assertEqual(findings["AUTH-003"]["host"], "auth-server-01")

    def test_integrity_ingest_correlates_only_same_host_within_window(self):
        events = [
            self.event("matched", "2026-08-12 02:20:05"),
            self.event("window_end", "2026-08-12 02:49:05"),
            self.event("late", "2026-08-12 02:49:06"),
            self.event("same_second", "2026-08-12 02:19:05"),
            self.event("before", "2026-08-12 02:18:59"),
            self.event("other_host", "2026-08-12 02:20:05", "other-server"),
        ]
        events[1]["change_type"] = "NEW"
        events[1]["previous_sha256"] = None
        events[1] = self.sign_event(events[1])
        events[2]["change_type"] = "DELETED"
        events[2]["current_sha256"] = None
        events[2] = self.sign_event(events[2])
        self.write_events(events + [events[0]])
        self.build(integrity=True)
        report = run_detections(self.database)
        self.assertEqual(report["total_integrity_events"], 6)
        findings = report["findings"]
        changes = [finding for finding in findings if finding["rule_id"] == "FIM-001"]
        correlated = [finding for finding in findings if finding["rule_id"] == "CORR-001"]
        self.assertEqual(len(changes), 6)
        self.assertEqual(len(correlated), 2)
        self.assertEqual({f["evidence"]["path"] for f in correlated}, {
            "config/matched.conf", "config/window_end.conf",
        })
        self.assertEqual({f["evidence"]["elapsed_seconds"] for f in correlated}, {60, 1800})
        self.assertTrue(all(f["severity"] == "high" for f in correlated))
        self.assertTrue(all(f["evidence"]["integrity_finding_id"] in {
            change["finding_id"] for change in changes
        } for f in correlated))

        # A repeated import (even with duplicate lines) leaves the report unchanged.
        self.build(integrity=True)
        self.assertEqual(run_detections(self.database), report)
        self.build()
        self.assertEqual(run_detections(self.database), report)

    def test_invalid_and_conflicting_integrity_import_preserves_database(self):
        event = self.event("first", "2026-08-12 02:25:00")
        self.write_events([event])
        self.build(integrity=True)
        before = run_detections(self.database)

        bad_event = self.event("invalid", "2026-08-12 02:26:00")
        bad_event["path"] = "../outside.txt"
        self.write_events([bad_event])
        with self.assertRaisesRegex(ValueError, "Invalid integrity event"):
            self.build(integrity=True)
        self.assertEqual(run_detections(self.database), before)

        conflicting = {**event, "path": "different.conf"}
        self.write_events([self.event("new", "2026-08-12 02:27:00"), conflicting])
        with self.assertRaisesRegex(ValueError, "event_id does not match"):
            self.build(integrity=True)
        self.assertEqual(run_detections(self.database), before)

    def test_legacy_csv_without_host_cannot_correlate(self):
        events = [(f"2026-08-12 02:1{i}:00", "failed", "auth-server-01") for i in range(5)]
        events.append(("2026-08-12 02:15:00", "success", "auth-server-01"))
        auth_csv = self.write_auth_fixture(events, include_host=False)
        self.write_events([self.event("later", "2026-08-12 02:20:00")])
        self.build(integrity=True, auth_csv=auth_csv)
        report = run_detections(self.database)
        self.assertEqual(report["total_authentication_events"], 6)
        self.assertEqual({f["rule_id"] for f in report["findings"]}, {"AUTH-001", "AUTH-003", "FIM-001"})
        for finding in report["findings"]:
            if finding["source"] == "authentication":
                self.assertIsNone(finding["host"])

    def test_compromise_requires_five_prior_failures_on_same_host(self):
        auth_events = [("2026-08-12 02:00:00", "success", "auth-server-01")]
        auth_events += [(f"2026-08-12 02:1{i}:00", "failed", "auth-server-01") for i in range(5)]
        auth_events += [
            ("2026-08-12 02:15:00", "success", "auth-server-01"),
            ("2026-08-12 02:16:00", "failed", "auth-server-01"),
            ("2026-08-12 02:17:00", "success", "unrelated-host"),
        ]
        self.build(auth_csv=self.write_auth_fixture(auth_events))
        findings = [f for f in run_detections(self.database)["findings"] if f["rule_id"] == "AUTH-003"]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["timestamp"], "2026-08-12 02:15:00")
        self.assertEqual(findings[0]["evidence"]["failed_attempts"], 5)

    def test_correlation_retains_later_qualifying_success_in_same_episode(self):
        auth_events = [(f"2026-08-12 02:1{i}:00", "failed", "auth-server-01") for i in range(5)]
        auth_events.extend([
            ("2026-08-12 02:15:00", "success", "auth-server-01"),
            ("2026-08-12 02:35:00", "success", "auth-server-01"),
        ])
        self.write_events([self.event("later", "2026-08-12 02:50:00")])
        self.build(integrity=True, auth_csv=self.write_auth_fixture(auth_events))
        report = run_detections(self.database)
        compromises = [f for f in report["findings"] if f["rule_id"] == "AUTH-003"]
        correlations = [f for f in report["findings"] if f["rule_id"] == "CORR-001"]
        self.assertEqual(len(compromises), 1)
        self.assertEqual(compromises[0]["evidence"]["successful_logins"], [
            "2026-08-12 02:15:00", "2026-08-12 02:35:00",
        ])
        self.assertEqual(len(correlations), 1)
        self.assertEqual(correlations[0]["evidence"]["successful_login"], "2026-08-12 02:35:00")
        self.assertEqual(correlations[0]["evidence"]["elapsed_seconds"], 900)

    def test_integrity_only_import_without_auth_csv_and_with_existing_auth(self):
        self.write_events([self.event("first", "2026-08-12 02:20:05")])
        result = subprocess.run(
            [sys.executable, str(ROOT / "src/init_db.py"), "--database", str(self.database),
             "--auth-csv", str(self.work / "missing.csv"), "--integrity-only",
             "--integrity-events", str(self.events_file)],
            cwd=self.work, check=True, capture_output=True, text=True,
        )
        self.assertIn("Retained 0 authentication events", result.stdout)
        report = run_detections(self.database)
        self.assertEqual(report["total_authentication_events"], 0)
        self.assertEqual([f["rule_id"] for f in report["findings"]], ["FIM-001"])

        self.build()
        before = run_detections(self.database)
        build_database(database=self.database, integrity_events=self.events_file, integrity_only=True)
        self.assertEqual(run_detections(self.database), before)

    def test_legacy_database_is_readable_then_migrated_without_losing_auth_events(self):
        self.build()
        with closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute("DROP INDEX security_events_detection_idx;")
            connection.execute("ALTER TABLE security_events DROP COLUMN host;")
            connection.execute("DROP TABLE file_integrity_events;")

        legacy_report = run_detections(self.database)
        self.assertEqual(legacy_report["total_authentication_events"], 50064)
        self.assertEqual(legacy_report["total_integrity_events"], 0)
        self.assertTrue(all(f["host"] is None for f in legacy_report["findings"]))
        with closing(sqlite3.connect(self.database)) as connection, connection:
            columns = [column[1] for column in connection.execute("PRAGMA table_info(security_events)")]
            self.assertNotIn("host", columns)

        self.write_events([self.event("first", "2026-08-12 02:20:05")])
        build_database(database=self.database, integrity_events=self.events_file, integrity_only=True)
        report = run_detections(self.database)
        self.assertEqual(report["total_authentication_events"], 50064)
        self.assertEqual(report["total_integrity_events"], 1)
        self.assertNotIn("CORR-001", {f["rule_id"] for f in report["findings"]})


if __name__ == "__main__":
    unittest.main()
