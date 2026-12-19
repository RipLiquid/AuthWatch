import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src.integrity_checker import create_baseline
from src.monitor import monitor_once
from src.run_detections import run_detections


class TestMonitor(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.monitored = self.root / "monitored"
        self.monitored.mkdir()
        self.file = self.monitored / "config.txt"
        self.file.write_bytes(b"approved")
        self.baseline = self.root / "baseline.json"
        self.output = self.root / "monitor"
        self.database = self.root / "authwatch.db"
        create_baseline(self.monitored, self.baseline, "lab-host", observed_at="2026-08-12 02:00:00")

    def scan(self, minute):
        return monitor_once(self.monitored, self.baseline, self.output,
                            database=self.database, observed_at=f"2026-08-12 02:{minute:02d}:00")

    def test_suppresses_persistent_change_but_reports_recurrence(self):
        self.file.write_bytes(b"changed")
        first = self.scan(1)
        self.assertEqual(len(first["events"]), 1)
        self.assertEqual(first["events"][0]["change_type"], "MODIFIED")
        self.assertEqual(self.scan(2)["events"], [])
        self.file.write_bytes(b"approved")
        self.assertEqual(self.scan(3)["events"], [])
        self.file.write_bytes(b"changed")
        repeat = self.scan(4)
        self.assertEqual(len(repeat["events"]), 1)
        self.assertNotEqual(first["events"][0]["event_id"], repeat["events"][0]["event_id"])
        self.assertEqual(run_detections(self.database)["total_integrity_events"], 2)
        self.assertEqual(len(list(self.output.glob("scan-*.jsonl"))), 4)

    def test_failed_import_replays_same_pending_observation(self):
        self.file.write_bytes(b"changed")
        with patch("src.monitor.build_database", side_effect=OSError("temporary database failure")):
            with self.assertRaisesRegex(OSError, "database failure"):
                self.scan(1)
        state = json.loads((self.output / "monitor-state.json").read_text(encoding="utf-8"))
        pending_id = state["pending"]["events"][0]["event_id"]
        with self.assertRaisesRegex(ValueError, "same database"):
            monitor_once(self.monitored, self.baseline, self.output, observed_at="2026-08-12 02:02:00")
        self.assertEqual(self.scan(2)["events"], [])
        report = run_detections(self.database)
        self.assertEqual(report["total_integrity_events"], 1)
        self.assertEqual(report["findings"][0]["evidence"]["event_id"], pending_id)
        self.assertIsNone(json.loads((self.output / "monitor-state.json").read_text(encoding="utf-8"))["pending"])

    def test_baseline_refresh_restarts_observations(self):
        self.file.write_bytes(b"changed")
        self.scan(1)
        create_baseline(self.monitored, self.baseline, "lab-host", replace=True, observed_at="2026-08-12 02:02:00")
        self.assertEqual(self.scan(3)["events"], [])
        self.file.write_bytes(b"approved")
        event = self.scan(4)["events"][0]
        self.assertNotEqual(event["previous_sha256"], event["current_sha256"])

    def test_rejects_monitor_outputs_inside_directory(self):
        with self.assertRaises(ValueError):
            monitor_once(self.monitored, self.baseline, self.monitored / "output")
        with self.assertRaises(ValueError):
            monitor_once(self.monitored, self.baseline, self.output, database=self.monitored / "data.db")

    def test_corrupted_state_is_rejected_without_losing_prior_exports(self):
        self.file.write_bytes(b"changed")
        first = self.scan(1)
        state_path = self.output / "monitor-state.json"
        state = json.loads(state_path.read_text(encoding="utf-8"))
        state.pop("baseline_digest")
        state_path.write_text(json.dumps(state), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "Invalid monitor state"):
            self.scan(2)
        self.assertTrue(Path(first["output"]).is_file())
        self.assertEqual(run_detections(self.database)["total_integrity_events"], 1)

    def test_rejects_hardlinked_lock_and_database_without_mutating_monitored_files(self):
        sentinel = self.monitored / "sentinel"
        sentinel.write_bytes(b"")
        db = self.monitored / "sentinel.db"
        with sqlite3.connect(db) as connection:
            connection.execute("CREATE TABLE sample (value TEXT)")
        connection.close()
        self.output.mkdir()
        try:
            os.link(sentinel, self.output / "monitor.lock")
            os.link(db, self.database)
        except OSError:
            self.skipTest("Hard links are unavailable")
        before = db.read_bytes()
        with self.assertRaisesRegex(ValueError, "separate regular files"):
            monitor_once(self.monitored, self.baseline, self.output)
        self.assertEqual(sentinel.read_bytes(), b"")
        (self.output / "monitor.lock").unlink()
        with self.assertRaisesRegex(ValueError, "separate regular files"):
            self.scan(1)
        self.assertEqual(db.read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
