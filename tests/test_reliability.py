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
from src.generate_logs import generate_logs
from src.init_db import CREATE_TABLE
from src.run_detections import DetectionConfig, run_detections


ROOT = Path(__file__).resolve().parents[1]
ORIGIN = datetime(2026, 8, 12, 2, 0)


class TestRollingDetections(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.work = Path(directory.name)
        self.database = self.work / "events.db"
        self.rows = []

    def event(self, offset, *, host="host01", source="192.0.2.10", username="admin", status="failed"):
        timestamp = (ORIGIN + timedelta(seconds=offset)).isoformat(sep=" ")
        self.rows.append((timestamp, username, source, "Canada", "login", status, "linux", "fixture", host))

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
        return run_detections(self.database, config=config)

    def test_all_rules_cross_clock_hour_boundary(self):
        for index, offset in enumerate((-120, -60, -1, 30, 60)):
            self.event(offset)
            self.event(offset, source="192.0.2.20", username=f"user{index}")
        self.event(-300, status="success")
        self.event(65, status="success")
        self.event(90)
        findings = self.report()["findings"]
        self.assertEqual(len(findings), 3)
        by_rule = {finding["rule_id"]: finding for finding in findings}
        self.assertEqual(by_rule["AUTH-001"]["evidence"]["failed_attempts"], 6)
        self.assertEqual(by_rule["AUTH-002"]["evidence"]["targeted_accounts"], 5)
        self.assertEqual(by_rule["AUTH-003"]["evidence"]["failed_attempts"], 5)
        self.assertEqual(by_rule["AUTH-003"]["timestamp"], "2026-08-12 02:01:05")
        self.assertEqual(by_rule["AUTH-003"]["evidence"]["last_failure"], "2026-08-12 02:01:00")

    def test_lower_boundary_inclusive_and_just_outside_excluded(self):
        for index, offset in enumerate((-1800, -900, -600, -300, 0)):
            self.event(offset)
            self.event(offset, host="multi", username=f"user{index}")
            self.event(-1801 if index == 0 else offset, host="outside")
        self.event(0, host="strict", status="success")
        for offset in (-1800, -900, -600, -300, -1):
            self.event(offset, host="strict")

        findings = self.report()["findings"]
        self.assertEqual({f["host"] for f in findings}, {"host01", "multi", "strict"})
        brute = next(f for f in findings if f["host"] == "host01")
        self.assertEqual(brute["evidence"]["first_failure"], brute["evidence"]["window_start"])
        self.assertIn("AUTH-003", {f["rule_id"] for f in findings if f["host"] == "strict"})

    def test_same_second_success_does_not_count_failures_as_prior(self):
        for _ in range(5):
            self.event(0)
        self.event(0, status="success")
        findings = self.report()["findings"]
        self.assertEqual([f["rule_id"] for f in findings], ["AUTH-001"])
        self.assertEqual(findings[0]["evidence"]["failed_attempts"], 5)

    def test_overlapping_windows_deduplicate_but_distinct_episodes_remain(self):
        for start in (0, 3600):
            for seconds in range(0, 600, 100):
                self.event(start + seconds)
            self.event(start + 600, status="success")
            self.event(start + 700, status="success")
        findings = self.report()["findings"]
        brute = [f for f in findings if f["rule_id"] == "AUTH-001"]
        compromise = [f for f in findings if f["rule_id"] == "AUTH-003"]
        self.assertEqual(len(brute), 2)
        self.assertEqual(len(compromise), 2)
        for finding in brute:
            self.assertEqual(finding["evidence"]["failed_attempts"], 6)
            self.assertEqual(finding["evidence"]["episode_start"], finding["evidence"]["first_failure"])
            self.assertEqual(finding["evidence"]["episode_end"], finding["evidence"]["last_failure"])
        for finding in compromise:
            self.assertEqual(len(finding["evidence"]["successful_logins"]), 2)
            self.assertEqual(finding["evidence"]["successful_login"], finding["evidence"]["successful_logins"][0])

    def test_threshold_and_window_override_using_normal_cli(self):
        for offset in (-240, -180, -120, -60, 0):
            self.event(offset)
        self.report()

        report = run_detections(
            self.database,
            config=DetectionConfig(brute_force_window_minutes=2, brute_force_threshold=3),
        )
        self.assertEqual(len(report["findings"]), 1)
        self.assertEqual(report["findings"][0]["evidence"]["failed_attempts"], 3)
        self.assertEqual(report["findings"][0]["evidence"]["threshold"], 3)
        result = subprocess.run(
            [sys.executable, str(ROOT / "src/run_detections.py"), "--database", str(self.database),
             "--window-minutes", "2", "--brute-force-window-minutes", "5",
             "--brute-force-threshold", "6", "--json"],
            cwd=self.work, check=True, capture_output=True, text=True,
        )
        configured = json.loads(result.stdout)
        self.assertEqual(configured["findings"], [])
        self.assertEqual(configured["detection_config"]["brute_force_window_minutes"], 5)
        self.assertEqual(configured["detection_config"]["multi_account_window_minutes"], 2)
        with self.assertRaisesRegex(ValueError, "positive integer"):
            DetectionConfig(compromise_threshold=0)


class TestReliabilityEvaluation(unittest.TestCase):
    def test_default_metrics_are_reproducible_and_include_errors(self):
        report = evaluate()
        self.assertEqual(report, evaluate())
        self.assertEqual(report["total_scenarios"], 42)
        self.assertEqual(report["micro_average"]["true_positive"], 24)
        self.assertEqual(report["micro_average"]["false_positive"], 9)
        self.assertEqual(report["micro_average"]["false_negative"], 6)
        self.assertAlmostEqual(report["micro_average"]["precision"], 24 / 33)
        self.assertAlmostEqual(report["micro_average"]["recall"], 24 / 30)

    def test_tuning_changes_predictions_not_scenario_labels(self):
        default = evaluate((42,))
        tuned = evaluate((42,), config=DetectionConfig(brute_force_threshold=20))
        self.assertEqual([c["expected_rules"] for c in tuned["scenarios"]],
                         [c["expected_rules"] for c in default["scenarios"]])
        self.assertLess(tuned["metrics"]["AUTH-001"]["true_positive"],
                        default["metrics"]["AUTH-001"]["true_positive"])

    def test_generator_same_seed_reproduces_data_and_other_seed_changes_noise(self):
        with tempfile.TemporaryDirectory() as directory:
            first = Path(directory) / "first.csv"
            second = Path(directory) / "second.csv"
            third = Path(directory) / "third.csv"
            generate_logs(20, output=first, seed=42)
            generate_logs(20, output=second, seed=42)
            generate_logs(20, output=third, seed=43)
            self.assertEqual(first.read_bytes(), second.read_bytes())
            self.assertNotEqual(first.read_bytes(), third.read_bytes())


if __name__ == "__main__":
    unittest.main()
