"""Smoke-test the installed distribution away from the source checkout."""

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


@unittest.skipUnless(importlib.util.find_spec("authwatch"), "install the wheel or sdist for package smoke tests")
class TestInstalledPackage(unittest.TestCase):
    def test_installed_console_and_python_module(self):
        console = Path(sys.executable).with_name("authwatch.exe" if os.name == "nt" else "authwatch")
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)

            def run(*arguments, check=True):
                return subprocess.run(arguments, cwd=workspace, check=check, capture_output=True, text=True)

            self.assertIn("authwatch ", run(str(console), "--version").stdout)
            self.assertIn("evaluate", run(sys.executable, "-m", "authwatch", "--help").stdout)

            run(str(console), "generate", "--normal-count", "0")
            self.assertTrue((workspace / "data" / "authentication_logs.csv").is_file())
            run(str(console), "ingest")
            result = run(str(console), "detect", "--json")
            self.assertEqual(json.loads(result.stdout)["total_authentication_events"], 64)

            run(sys.executable, "-m", "authwatch", "demo")
            demo_report = json.loads((workspace / "data" / "integrity_demo" / "findings.json").read_text())
            self.assertEqual(demo_report["total_integrity_events"], 3)
            self.assertEqual(sum(f["rule_id"] == "CORR-001" for f in demo_report["findings"]), 3)

            evaluation = json.loads(run(str(console), "evaluate", "--seeds", "42", "--json").stdout)
            self.assertEqual(evaluation["seeds"], [42])
            self.assertEqual(set(evaluation["metrics"]), {"AUTH-001", "AUTH-002", "AUTH-003"})

            # Propagate any file integrity error as a nonzero console status.
            failed = run(str(console), "integrity", "scan", "--directory", "missing", "--baseline", "baseline.json", "--output", "changes.jsonl", check=False)
            self.assertNotEqual(failed.returncode, 0)

    def test_advanced_import_monitor_and_demo(self):
        console = Path(sys.executable).with_name("authwatch.exe" if os.name == "nt" else "authwatch")
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)

            def run(*arguments):
                return subprocess.run([str(console), *arguments], cwd=workspace, check=True,
                                      capture_output=True, text=True)

            run("demo", "--advanced")
            report = json.loads((workspace / "data/integrity_demo/findings.json").read_text(encoding="utf-8"))
            self.assertEqual(report["total_authentication_events"], 50091)
            self.assertEqual(len(report["findings"]), 19)
            self.assertTrue({"AUTH-004", "AUTH-005", "AUTH-006", "AUTH-007"}.issubset(
                {finding["rule_id"] for finding in report["findings"]}))
            self.assertEqual(
                json.loads(run("detect", "--advanced", "--database", "data/integrity_demo/authwatch.db", "--json").stdout),
                report,
            )
            evaluation = json.loads(run("evaluate", "--advanced", "--seeds", "42", "--json").stdout)
            self.assertEqual(evaluation["total_scenarios"], 25)
            self.assertEqual(set(evaluation["metrics"]), {f"AUTH-{number:03}" for number in range(1, 8)})

            event = {"timestamp": "2026-08-12T02:00:00Z", "username": "alice",
                     "source_ip": "192.0.2.10", "status": "success", "host": "lab"}
            (workspace / "source.jsonl").write_text(json.dumps(event) + "\n", encoding="utf-8")
            run("import-logs", "--format", "native-jsonl", "--input", "source.jsonl", "--output", "events.csv")
            run("ingest", "--auth-csv", "events.csv", "--database", "custom.db")
            self.assertEqual(json.loads(run("detect", "--database", "custom.db", "--json").stdout)["total_authentication_events"], 1)

            monitored = workspace / "monitored"
            monitored.mkdir()
            (monitored / "config").write_bytes(b"before")
            run("integrity", "baseline", "--directory", "monitored", "--baseline", "baseline.json", "--host", "lab")
            (monitored / "config").write_bytes(b"after")
            run("monitor", "--directory", "monitored", "--baseline", "baseline.json", "--output-dir", "observations",
                "--count", "1", "--database", "custom.db")
            findings = json.loads(run("detect", "--database", "custom.db", "--json").stdout)
            self.assertEqual(findings["total_integrity_events"], 1)


if __name__ == "__main__":
    unittest.main()
