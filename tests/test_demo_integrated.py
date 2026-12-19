import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class TestIntegratedDemo(unittest.TestCase):
    def test_demo_produces_repeatable_correlated_findings(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            command = [sys.executable, str(ROOT / "src" / "demo_integrated.py"),
                       "--output-dir", str(output)]

            subprocess.run(command, cwd=output, check=True, capture_output=True, text=True)
            report_path = output / "findings.json"
            events_path = output / "integrity_events.jsonl"
            first_report = json.loads(report_path.read_text(encoding="utf-8"))
            first_events = [json.loads(line) for line in events_path.read_text(encoding="utf-8").splitlines()]

            self.assertEqual(first_report["total_authentication_events"], 50064)
            self.assertEqual(first_report["total_integrity_events"], 3)
            self.assertEqual({event["change_type"] for event in first_events}, {"NEW", "MODIFIED", "DELETED"})
            modified = next(event for event in first_events if event["change_type"] == "MODIFIED")
            self.assertEqual(modified["previous_sha256"], hashlib.sha256(b"require_mfa=true\n").hexdigest())
            self.assertEqual(modified["current_sha256"], hashlib.sha256(b"require_mfa=false\n").hexdigest())
            findings = first_report["findings"]
            self.assertEqual(sum(finding["source"] == "authentication" for finding in findings), 3)
            self.assertEqual(sum(finding["source"] == "file_integrity" for finding in findings), 3)
            self.assertEqual(sum(finding["source"] == "correlation" for finding in findings), 3)
            self.assertTrue(all(event["host"] == "auth-server-01" for event in first_events))

            subprocess.run(command, cwd=output, check=True, capture_output=True, text=True)
            self.assertEqual(json.loads(report_path.read_text(encoding="utf-8")), first_report)
            self.assertEqual([json.loads(line) for line in events_path.read_text(encoding="utf-8").splitlines()], first_events)

    def test_advanced_demo_includes_all_new_authentication_rules(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            subprocess.run([sys.executable, str(ROOT / "src" / "demo_integrated.py"),
                            "--advanced", "--output-dir", str(output)], cwd=output,
                           check=True, capture_output=True, text=True)
            report = json.loads((output / "findings.json").read_text(encoding="utf-8"))
            self.assertEqual(report["total_authentication_events"], 50091)
            self.assertEqual(report["total_integrity_events"], 3)
            self.assertTrue({"AUTH-004", "AUTH-005", "AUTH-006", "AUTH-007"}.issubset(
                {finding["rule_id"] for finding in report["findings"]}))
            self.assertEqual(sum(finding["rule_id"] == "CORR-001" for finding in report["findings"]), 3)


if __name__ == "__main__":
    unittest.main()
