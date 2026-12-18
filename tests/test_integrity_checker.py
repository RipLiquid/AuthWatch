import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src.integrity_checker import calculate_hash, create_baseline, scan_directory, scan_integrity


ROOT = Path(__file__).resolve().parents[1]
BASELINE_TIME = "2026-08-12 02:10:00"
SCAN_TIME = "2026-08-12 02:20:00"


class TestIntegrityChecker(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.parent = Path(self.temporary.name)
        self.root = self.parent / "monitored"
        self.root.mkdir()
        self.baseline = self.parent / "baseline.json"
        self.output = self.parent / "changes.jsonl"

    def write_file(self, name, content):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        return path

    def build_baseline(self, **kwargs):
        return create_baseline(self.root, self.baseline, "auth-server-01", observed_at=BASELINE_TIME, **kwargs)

    def scan(self, **kwargs):
        return scan_integrity(self.root, self.baseline, self.output, observed_at=SCAN_TIME, **kwargs)

    def test_calculate_hash(self):
        path = self.write_file("hello.txt", b"hello")
        self.assertEqual(calculate_hash(path), "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")

    def test_snapshot_preserves_distinct_relative_paths(self):
        self.write_file("one/config.txt", b"one")
        self.write_file("two/config.txt", b"two")
        snapshot = scan_directory(self.root)
        self.assertEqual(snapshot, {
            "one/config.txt": hashlib.sha256(b"one").hexdigest(),
            "two/config.txt": hashlib.sha256(b"two").hexdigest(),
        })
        baseline = self.build_baseline()
        self.assertEqual(baseline, json.loads(self.baseline.read_text(encoding="utf-8")))
        self.assertEqual(baseline["schema_version"], 1)
        self.assertEqual(baseline["algorithm"], "sha256")
        self.assertEqual(baseline["root"], str(self.root.resolve()))
        self.assertEqual(baseline["created_at"], BASELINE_TIME)
        self.assertEqual(baseline["host"], "auth-server-01")
        self.assertEqual(baseline["files"], snapshot)

    def test_scan_detects_four_states_and_stable_event_ids(self):
        config = self.write_file("config/app.txt", b"original")
        notes = self.write_file("notes.txt", b"notes")
        self.write_file("assets/stable.txt", b"unchanged")
        self.build_baseline()
        baseline_contents = self.baseline.read_bytes()

        config.write_bytes(b"modified")
        notes.unlink()
        self.write_file("new.txt", b"new")
        result = self.scan()
        self.assertEqual(result["summary"], {"unchanged": 1, "modified": 1, "new": 1, "deleted": 1})
        self.assertEqual(self.baseline.read_bytes(), baseline_contents)
        self.assertEqual(result["events"], [json.loads(line) for line in self.output.read_text(encoding="utf-8").splitlines()])
        by_type = {event["change_type"]: event for event in result["events"]}
        expected = {
            "MODIFIED": ("config/app.txt", b"original", b"modified"),
            "NEW": ("new.txt", None, b"new"),
            "DELETED": ("notes.txt", b"notes", None),
        }
        for state, (path, previous, current) in expected.items():
            event = by_type[state]
            self.assertEqual(event["path"], path)
            self.assertEqual(event["host"], "auth-server-01")
            self.assertEqual(event["timestamp"], SCAN_TIME)
            self.assertEqual(event["previous_sha256"], hashlib.sha256(previous).hexdigest() if previous else None)
            self.assertEqual(event["current_sha256"], hashlib.sha256(current).hexdigest() if current else None)
            self.assertRegex(event["event_id"], r"^[0-9a-f]{64}$")
        self.assertEqual(len({event["event_id"] for event in result["events"]}), 3)
        self.assertEqual(self.scan(), result)

    def test_unchanged_scan_writes_empty_output(self):
        self.write_file("stable.txt", b"stable")
        self.build_baseline()
        self.output.write_text("old results", encoding="utf-8")
        self.assertEqual(self.scan(), {"summary": {"unchanged": 1, "modified": 0, "new": 0, "deleted": 0}, "events": []})
        self.assertEqual(self.output.read_bytes(), b"")

    def test_existing_baseline_requires_explicit_replace(self):
        self.write_file("config.txt", b"original")
        self.build_baseline()
        saved = self.baseline.read_bytes()
        self.write_file("config.txt", b"updated")
        with self.assertRaises(FileExistsError):
            self.build_baseline()
        self.assertEqual(self.baseline.read_bytes(), saved)
        self.build_baseline(replace=True)
        self.assertEqual(self.scan()["summary"]["unchanged"], 1)

    def test_artifacts_must_stay_outside_monitored_directory(self):
        with self.assertRaises(ValueError):
            create_baseline(self.root, self.root / "baseline.json", "host")
        self.build_baseline()
        with self.assertRaises(ValueError):
            scan_integrity(self.root, self.baseline, self.root / "changes.jsonl")
        with self.assertRaises(ValueError):
            scan_integrity(self.root, self.baseline, self.baseline)

    def test_missing_root_and_wrong_root_are_rejected(self):
        self.build_baseline()
        other = self.parent / "other"
        with self.assertRaises(FileNotFoundError):
            scan_integrity(other, self.baseline, self.output)
        other.mkdir()
        with self.assertRaisesRegex(ValueError, "different monitored directory"):
            scan_integrity(other, self.baseline, self.output)
        self.assertFalse(self.output.exists())

    def test_corrupt_baseline_is_rejected(self):
        baseline = self.build_baseline()
        for name, digest in [("../escape.txt", "a" * 64), ("/absolute.txt", "a" * 64), ("bad.txt", "not-a-digest")]:
            with self.subTest(name=name):
                baseline["files"] = {name: digest}
                self.baseline.write_text(json.dumps(baseline), encoding="utf-8")
                with self.assertRaises(ValueError):
                    self.scan()
        baseline["files"] = {}
        duplicate = json.dumps(baseline).replace('"files": {}', '"files": {}, "files": {}')
        self.baseline.write_text(duplicate, encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "Duplicate baseline key"):
            self.scan()
        self.assertFalse(self.output.exists())

    def test_partial_scan_preserves_baseline_and_previous_output(self):
        self.write_file("config.txt", b"config")
        self.build_baseline()
        saved = self.baseline.read_bytes()
        self.output.write_text("previous evidence", encoding="utf-8")
        with patch("src.integrity_checker.calculate_hash", side_effect=PermissionError("unreadable file")):
            with self.assertRaises(PermissionError):
                self.scan()
            with self.assertRaises(PermissionError):
                self.build_baseline(replace=True)
        self.assertEqual(self.output.read_text(encoding="utf-8"), "previous evidence")
        self.assertEqual(self.baseline.read_bytes(), saved)

    def test_scan_rejects_symbolic_links(self):
        outside = self.parent / "outside.txt"
        outside.write_text("outside", encoding="utf-8")
        link = self.root / "linked.txt"
        try:
            link.symlink_to(outside)
        except (OSError, NotImplementedError):
            self.skipTest("Symbolic link creation is unavailable")
        with self.assertRaises(ValueError):
            scan_directory(self.root)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "Named pipes are unavailable")
    def test_scan_rejects_named_pipes(self):
        os.mkfifo(self.root / "pipe")
        with self.assertRaises(ValueError):
            scan_directory(self.root)

    def test_scan_timestamp_cannot_precede_baseline(self):
        self.build_baseline()
        with self.assertRaisesRegex(ValueError, "precedes baseline creation"):
            scan_integrity(self.root, self.baseline, self.output, observed_at="2026-08-12 02:00:00")

    def test_cli_baseline_and_scan(self):
        self.write_file("stable.txt", b"old")
        baseline = subprocess.run([
            sys.executable, "src/integrity_checker.py", "baseline", "--directory", str(self.root), "--baseline",
            str(self.baseline), "--host", "cli-host", "--observed-at", BASELINE_TIME,
        ], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(baseline.returncode, 0, baseline.stderr)
        self.write_file("stable.txt", b"new")
        scan = subprocess.run([
            sys.executable, "src/integrity_checker.py", "scan", "--directory", str(self.root), "--baseline",
            str(self.baseline), "--output", str(self.output), "--observed-at", SCAN_TIME,
        ], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(scan.returncode, 0, scan.stderr)
        self.assertIn("[MODIFIED] stable.txt", scan.stdout)
        self.assertIn("Modified: 1", scan.stdout)
        self.assertEqual(json.loads(self.output.read_text(encoding="utf-8"))["host"], "cli-host")
        invalid = subprocess.run([
            sys.executable, "src/integrity_checker.py", "scan", "--directory", str(self.root), "--baseline",
            str(self.baseline), "--output", str(self.root / "inside.jsonl"),
        ], cwd=ROOT, capture_output=True, text=True)
        self.assertNotEqual(invalid.returncode, 0)
        self.assertIn("must be outside", invalid.stderr)


if __name__ == "__main__":
    unittest.main()
