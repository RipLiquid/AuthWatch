import csv
import json
import tempfile
import unittest
from pathlib import Path

from src.init_db import build_database
from src.log_import import import_logs
from src.run_detections import run_detections


class TestLogImport(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.source = self.root / "source.txt"
        self.output = self.root / "events.csv"

    def read_rows(self):
        with self.output.open(encoding="utf-8", newline="") as stream:
            return list(csv.DictReader(stream))

    def test_native_jsonl_normalizes_timezone_and_ip_without_labels(self):
        row = {"timestamp": "2026-08-12T04:00:00+02:00", "username": "alice",
               "source_ip": "::ffff:192.0.2.10", "status": "success", "host": "lab",
               "attack_type": "untrusted-label", "country": "CA", "device": "device-1"}
        self.source.write_text(json.dumps(row) + "\n", encoding="utf-8")
        self.assertEqual(import_logs(self.source, self.output, "native-jsonl"), {"imported": 1, "skipped": 0})
        normalized = self.read_rows()[0]
        self.assertEqual(normalized["timestamp"], "2026-08-12 02:00:00")
        self.assertEqual(normalized["source_ip"], "192.0.2.10")
        self.assertEqual(normalized["attack_type"], "unlabeled")
        self.assertEqual(normalized["host"], "lab")

    def test_windows_events_and_non_network_records(self):
        def event(event_id, ip):
            return f'''<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
              <System><EventID>{event_id}</EventID><TimeCreated SystemTime="2026-08-12T02:00:00.1234567Z"/>
              <Computer>lab-host</Computer></System><EventData>
              <Data Name="TargetUserName">alice</Data><Data Name="TargetDomainName">LAB</Data>
              <Data Name="IpAddress">{ip}</Data><Data Name="WorkstationName">test-pc</Data>
              </EventData></Event>'''
        self.source.write_text("<Events>" + event(4624, "192.0.2.10") + event(4625, "192.0.2.11") +
                               event(4625, "-") + event(4634, "192.0.2.10") + "</Events>", encoding="utf-8")
        self.assertEqual(import_logs(self.source, self.output, "windows-xml"), {"imported": 2, "skipped": 2})
        rows = self.read_rows()
        self.assertEqual([row["status"] for row in rows], ["success", "failed"])
        self.assertEqual(rows[0]["username"], "LAB\\alice")
        self.assertEqual(rows[0]["host"], "lab-host")
        self.assertEqual(rows[0]["device"], "test-pc")

    def test_entra_json_keeps_device_location_and_omits_physical_host(self):
        record = {"createdDateTime": "2026-08-12T02:00:00Z", "userPrincipalName": "alice@example.test",
                  "ipAddress": "2001:db8::1", "status": {"errorCode": 0},
                  "location": {"countryOrRegion": "CA"}, "deviceDetail": {"deviceId": "lab-device"}}
        self.source.write_text(json.dumps({"value": [record, {**record, "status": {"errorCode": 50053},
                                                             "deviceDetail": {"operatingSystem": "Windows 11"}}]}), encoding="utf-8")
        self.assertEqual(import_logs(self.source, self.output, "entra-json"), {"imported": 2, "skipped": 0})
        rows = self.read_rows()
        self.assertEqual([row["status"] for row in rows], ["success", "failed"])
        self.assertEqual(rows[0]["country"], "CA")
        self.assertEqual(rows[0]["device"], "lab-device")
        self.assertEqual(rows[1]["device"], "os:Windows 11")
        self.assertEqual(rows[0]["host"], "")

    def test_sshd_import_runs_through_sqlite_detector(self):
        failed = [f"2026-08-12T02:0{i}:00Z lab sshd[12]: Failed password for invalid user alice from 192.0.2.20 port 1234 ssh2"
                  for i in range(5)]
        success = "2026-08-12T02:05:00Z lab sshd[13]: Accepted publickey for alice from 192.0.2.20 port 1234 ssh2"
        ignored = "2026-08-12T02:05:01Z lab sshd[13]: session opened"
        self.source.write_text("\n".join([*failed, success, ignored]), encoding="utf-8")
        self.assertEqual(import_logs(self.source, self.output, "sshd"), {"imported": 6, "skipped": 1})
        database = self.root / "authwatch.db"
        build_database(auth_csv=self.output, database=database)
        findings = run_detections(database)["findings"]
        self.assertTrue({"AUTH-001", "AUTH-003"}.issubset({finding["rule_id"] for finding in findings}))
        self.assertTrue(all(finding["host"] == "lab" for finding in findings))

    def test_invalid_export_preserves_previous_csv(self):
        self.output.write_bytes(b"existing export")
        self.source.write_text('{"timestamp":"bad","username":"alice","source_ip":"192.0.2.1","status":"success"}\n', encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "timestamp"):
            import_logs(self.source, self.output, "native-jsonl")
        self.assertEqual(self.output.read_bytes(), b"existing export")
        self.source.write_text('{"value":[],"@odata.nextLink":"https://example.test/next"}', encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "continuation"):
            import_logs(self.source, self.output, "entra-json")
        self.assertEqual(self.output.read_bytes(), b"existing export")

    def test_rejects_xml_document_types(self):
        self.source.write_bytes(b'<!DOCTYPE Events [<!ENTITY e "test">]><Events/>')
        with self.assertRaisesRegex(ValueError, "document types"):
            import_logs(self.source, self.output, "windows-xml")


if __name__ == "__main__":
    unittest.main()
