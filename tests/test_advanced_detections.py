import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from datetime import datetime, timedelta
from pathlib import Path

from src.evaluation import evaluate
from src.generate_logs import ADVANCED_HOST, generate_logs
from src.init_db import CREATE_TABLE, build_database
from src.run_detections import DetectionConfig, run_detections


ROOT = Path(__file__).resolve().parents[1]
ORIGIN = datetime(2026, 8, 12, 2)


class TestAdvancedDetections(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.work = Path(directory.name)
        self.database = self.work / "events.db"
        self.rows = []

    def event(self, offset, *, host="host01", source="192.0.2.10", username="admin",
              status="failed", country="Canada", device="device-01"):
        timestamp = (ORIGIN + timedelta(seconds=offset)).isoformat(sep=" ")
        self.rows.append((timestamp, username, source, country, "login", status, device, "fixture", host))

    def report(self, config=None):
        with closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute("DROP TABLE IF EXISTS security_events;")
            connection.execute(CREATE_TABLE)
            connection.executemany(
                """
                INSERT INTO security_events (
                    timestamp, username, source_ip, country, event_type,
                    status, device, attack_type, host
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, self.rows,
            )
        return run_detections(self.database, config=config or DetectionConfig(advanced=True))

    def test_spray_caps_per_account_and_preserves_broad_multi_account_signal(self):
        for index in range(7):
            for attempt in range(2):
                self.event(-130 + index * 30 + attempt, username=f"user{index}")
            for attempt in range(3):
                self.event(-130 + index * 30 + attempt, username=f"user{index}", source="192.0.2.20")
            self.event(index, username=f"user{index}", source="unknown")
        findings = self.report()["findings"]
        spray = [f for f in findings if f["rule_id"] == "AUTH-004"]
        self.assertEqual(len(spray), 1)
        self.assertEqual(spray[0]["evidence"]["source_ip"], "192.0.2.10")
        self.assertEqual(spray[0]["evidence"]["targeted_accounts"], 7)
        self.assertEqual(spray[0]["evidence"]["failed_attempts"], 14)
        self.assertEqual(spray[0]["evidence"]["observed_max_attempts_per_account"], 2)
        self.assertEqual(spray[0]["mitre_attack"][0]["technique_id"], "T1110.003")
        self.assertIn("192.0.2.20", {
            f["evidence"]["source_ip"] for f in findings if f["rule_id"] == "AUTH-002"
        })
        default = run_detections(self.database)
        self.assertNotIn("AUTH-004", {f["rule_id"] for f in default["findings"]})

    def test_distributed_guessing_requires_distinct_known_sources_same_host_and_user(self):
        for index, seconds in enumerate((-90, -60, -20, 10, 40)):
            self.event(seconds, username="target", source=f"198.51.100.{index + 1}")
            self.event(seconds, username="target", source=f"203.0.113.{index + 1}", host=f"other{index}")
            self.event(seconds, username=f"user{index}", source=f"192.0.2.{index + 1}")
            self.event(seconds, username="noip", source="unknown")
        findings = [f for f in self.report()["findings"] if f["rule_id"] == "AUTH-005"]
        self.assertEqual(len(findings), 1)
        evidence = findings[0]["evidence"]
        self.assertEqual((evidence["username"], evidence["failed_attempts"], evidence["distinct_sources"]), ("target", 5, 5))
        self.assertEqual(evidence["source_ips"], [f"198.51.100.{index}" for index in range(1, 6)])

    def test_prior_success_baselines_ignore_unknown_failed_and_same_second_history(self):
        for index in range(5):
            self.event(-86400 * (index + 1), status="success", country="Canada", device="device-01")
            self.event(-86400 * (index + 1), username="cold", status="failed", country="Canada")
            self.event(-86400 * (index + 1), username="osonly", status="success", country="unknown", device="Windows 11")
        self.event(-20, status="success", country="unknown", device="unknown")
        self.event(-10, country="Japan", device="device-02")  # Failed login is not history.
        self.event(0, status="success", country="Japan", device="device-02")
        self.event(1, status="success", country="japan", device="DEVICE-02")
        self.event(2, status="success", country="Canada", device="macOS 15")
        self.event(3, status="success", country="-", device="os:Chrome OS")
        self.event(0, username="cold", status="success", country="Japan", device="device-new")
        self.event(0, username="osonly", status="success", country="Japan", device="device-new")
        self.event(0, host="other", status="success", country="Japan", device="device-02")
        for _ in range(5):
            self.event(0, username="simultaneous", status="success", country="Canada")
        self.event(0, username="simultaneous", status="success", country="Japan", device="device-new")

        anomalies = [f for f in self.report()["findings"] if f["rule_id"] in ("AUTH-006", "AUTH-007")]
        self.assertEqual(len(anomalies), 2)
        by_rule = {f["rule_id"]: f for f in anomalies}
        self.assertEqual(by_rule["AUTH-006"]["evidence"]["prior_values"], ["canada"])
        self.assertEqual(by_rule["AUTH-006"]["evidence"]["prior_known_successes"], 5)
        self.assertEqual(by_rule["AUTH-007"]["evidence"]["prior_values"], ["device-01"])
        self.assertEqual(by_rule["AUTH-007"]["evidence"]["prior_known_successes"], 5)
        self.assertEqual(by_rule["AUTH-007"]["timestamp"], "2026-08-12 02:00:00")

    def test_baseline_lower_boundary_and_threshold_are_configurable(self):
        for index in range(5):
            offset = -86400 * (30 - index)
            self.event(offset, status="success")
            self.event(offset - 1, status="success", host="older")
        self.event(0, status="success", country="Japan", device="device-new")
        self.event(0, status="success", country="Japan", device="device-new", host="older")
        findings = [f for f in self.report()["findings"] if f["rule_id"] in ("AUTH-006", "AUTH-007")]
        self.assertEqual(len(findings), 2)
        self.assertTrue(all(f["host"] == "host01" for f in findings))
        shorter = DetectionConfig(advanced=True, baseline_days=29)
        self.assertFalse([f for f in run_detections(self.database, config=shorter)["findings"]
                          if f["rule_id"] in ("AUTH-006", "AUTH-007")])

    def test_advanced_cli_and_demo_profile(self):
        csv_file = self.work / "advanced.csv"
        generate_logs(normal_count=0, output=csv_file, advanced=True)
        build_database(auth_csv=csv_file, database=self.database)
        result = subprocess.run(
            [sys.executable, str(ROOT / "src/run_detections.py"), "--database", str(self.database),
             "--advanced", "--json"], cwd=self.work, check=True, capture_output=True, text=True,
        )
        report = json.loads(result.stdout)
        self.assertEqual(report["total_authentication_events"], 91)
        self.assertTrue(report["detection_config"]["advanced"])
        findings = [f for f in report["findings"] if f["host"] == ADVANCED_HOST]
        self.assertEqual({f["rule_id"] for f in findings}, {"AUTH-002", "AUTH-004", "AUTH-005", "AUTH-006", "AUTH-007"})
        self.assertTrue(all(f["mitre_attack"] for f in findings))
        self.assertTrue(all(technique["relationship"] == "potential"
                            for f in findings for technique in f["mitre_attack"]))


class TestAdvancedEvaluation(unittest.TestCase):
    def test_advanced_metrics_include_labeled_positive_and_negative_scenarios(self):
        report = evaluate(config=DetectionConfig(advanced=True))
        self.assertEqual(report["total_scenarios"], 75)
        self.assertEqual(report["micro_average"]["true_positive"], 39)
        self.assertEqual(report["micro_average"]["false_positive"], 24)
        self.assertEqual(report["micro_average"]["false_negative"], 6)
        for rule in ("AUTH-004", "AUTH-005", "AUTH-006", "AUTH-007"):
            self.assertGreater(report["metrics"][rule]["true_positive"], 0)
            self.assertGreater(report["metrics"][rule]["false_positive"], 0)
        self.assertEqual(evaluate()["total_scenarios"], 42)


if __name__ == "__main__":
    unittest.main()
