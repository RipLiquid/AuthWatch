import csv
import hashlib
import json
import tempfile
import unittest
from collections import Counter
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

from tools.build_site import PUBLIC_FILES, build_site


class SiteMarkup(HTMLParser):
    def __init__(self):
        super().__init__()
        self.scripts = []
        self.styles = []
        self.downloads = []
        self.inline_handlers = []
        self.policy = None
        self.ids = []

    def handle_starttag(self, tag, attributes):
        attrs = dict(attributes)
        if tag == "script":
            self.scripts.append(attrs.get("src"))
        if tag == "link" and attrs.get("rel") == "stylesheet":
            self.styles.append(attrs.get("href"))
        if tag == "a" and "download" in attrs:
            self.downloads.append(attrs.get("href"))
        if tag == "meta" and attrs.get("http-equiv") == "Content-Security-Policy":
            self.policy = attrs["content"]
        self.inline_handlers.extend(key for key, _ in attributes if key.startswith("on"))
        if "id" in attrs:
            self.ids.append(attrs["id"])


def load_site_data(directory):
    script = (directory / "data.js").read_text(encoding="utf-8")
    prefix = "window.AUTHWATCH_DATA = "
    assert script.startswith(prefix) and script.endswith(";\n")
    return json.loads(script[len(prefix):-2])


class TestExplorerSite(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.site = build_site(Path(cls.temporary.name) / "public")
        cls.payload = load_site_data(cls.site)
        cls.report = json.loads((cls.site / "downloads/findings.json").read_text(encoding="utf-8"))

    def test_public_artifact_has_exact_allowlist_and_manifest(self):
        files = {path.relative_to(self.site).as_posix() for path in self.site.rglob("*") if path.is_file()}
        self.assertEqual(files, PUBLIC_FILES)
        manifest = json.loads((self.site / "manifest.json").read_text(encoding="utf-8"))
        self.assertTrue(manifest["synthetic"])
        self.assertEqual(set(manifest["files"]), PUBLIC_FILES - {"manifest.json"})
        for name, expected in manifest["files"].items():
            self.assertEqual(hashlib.sha256((self.site / name).read_bytes()).hexdigest(), expected, name)
        self.assertFalse(any("authwatch.db" in file or "baseline" in file for file in files))

    def test_aggregates_reconcile_with_full_synthetic_downloads(self):
        with (self.site / "downloads/authentication_logs.csv").open(encoding="utf-8", newline="") as stream:
            auth = list(csv.DictReader(stream))
        integrity = [json.loads(line) for line in
                     (self.site / "downloads/integrity_events.jsonl").read_text(encoding="utf-8").splitlines()]
        overview = self.payload["overview"]
        self.assertTrue(self.payload["dataset"]["synthetic"])
        self.assertEqual(overview["authentication_events"], len(auth))
        self.assertEqual(overview["successful"], sum(event["status"] == "success" for event in auth))
        self.assertEqual(overview["failed"], sum(event["status"] == "failed" for event in auth))
        self.assertEqual(overview["integrity_events"], len(integrity))
        self.assertEqual(overview["findings"], len(self.report["findings"]))
        self.assertEqual(self.payload["findings"], self.report["findings"])
        failed_sources = Counter(event["source_ip"] for event in auth if event["status"] == "failed")
        self.assertEqual({entry["source_ip"]: entry["failed"] for entry in overview["failure_sources"]}, failed_sources)
        self.assertEqual(sum(day["failed"] + day["successful"] for day in overview["daily"]), len(auth))

    def test_investigation_events_reference_real_matching_findings(self):
        findings = {finding["finding_id"]: finding for finding in self.payload["findings"]}
        events = self.payload["events"]
        self.assertTrue(events)
        self.assertLess(len(events), self.payload["overview"]["authentication_events"])
        linked = {finding_id for event in events for finding_id in event["finding_ids"]}
        for finding in findings.values():
            if finding["source"] != "correlation":
                self.assertIn(finding["finding_id"], linked)
        with (self.site / "downloads/authentication_logs.csv").open(encoding="utf-8", newline="") as stream:
            auth = list(csv.DictReader(stream))
        fields = ("timestamp", "username", "source_ip", "country", "status", "device", "host", "event_type")
        source_events = {tuple(row[field] for field in fields) for row in auth}
        for event in events:
            self.assertTrue(set(event["finding_ids"]) <= findings.keys())
            if event["kind"] == "authentication":
                self.assertIn(tuple(event[field] for field in fields), source_events)
                self.assertNotIn("attack_type", event)
                for finding_id in event["finding_ids"]:
                    finding = findings[finding_id]
                    self.assertEqual(event["host"], finding["host"])
                    self.assertEqual(event["source_ip"], finding["evidence"]["source_ip"])
            else:
                self.assertFalse(Path(event["path"]).is_absolute())
                self.assertNotIn("..", event["path"].split("/"))

    def test_html_uses_only_bundled_assets_and_accessible_targets(self):
        markup = SiteMarkup()
        markup.feed((self.site / "index.html").read_text(encoding="utf-8"))
        self.assertEqual(markup.scripts, ["data.js", "app.js"])
        self.assertEqual(markup.styles, ["styles.css"])
        self.assertFalse(markup.inline_handlers)
        self.assertEqual(len(markup.ids), len(set(markup.ids)))
        self.assertIn("connect-src 'none'", markup.policy)
        self.assertIn("script-src 'self'", markup.policy)
        for name in markup.downloads:
            self.assertFalse(urlsplit(name).scheme)
            self.assertTrue((self.site / name).is_file(), name)
        self.assertIn("downloads/authentication_logs.csv", markup.downloads)
        self.assertIn("downloads/integrity_events.jsonl", markup.downloads)
        self.assertIn("downloads/findings.json", markup.downloads)

    def test_build_refuses_unrelated_existing_files(self):
        destination = Path(self.temporary.name) / "unrelated"
        destination.mkdir()
        unrelated = destination / "important.txt"
        unrelated.write_text("preserve this file", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "Unexpected file"):
            build_site(destination)
        self.assertEqual(unrelated.read_text(encoding="utf-8"), "preserve this file")

    def test_repeated_build_is_deterministic(self):
        hashes = {name: hashlib.sha256((self.site / name).read_bytes()).hexdigest() for name in PUBLIC_FILES}
        build_site(self.site)
        self.assertEqual({name: hashlib.sha256((self.site / name).read_bytes()).hexdigest()
                          for name in PUBLIC_FILES}, hashes)


if __name__ == "__main__":
    unittest.main()
