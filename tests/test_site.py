import csv
import hashlib
import json
import tempfile
import unittest
from collections import Counter
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

from tools.build_site import BASELINE_CONTEXT_LIMIT, BASELINE_FIELDS, FONT_ASSETS, PUBLIC_FILES, build_site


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
        self.assertEqual(manifest["profile"], "advanced")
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
        self.assertEqual(self.payload["dataset"]["profile"], "advanced")
        self.assertEqual(overview["authentication_events"], len(auth))
        self.assertEqual(overview["successful"], sum(event["status"] == "success" for event in auth))
        self.assertEqual(overview["failed"], sum(event["status"] == "failed" for event in auth))
        self.assertEqual(overview["integrity_events"], len(integrity))
        self.assertEqual(overview["hosts"], len({row["host"] for row in auth}))
        self.assertEqual(overview["integrity_hosts"], len({event["host"] for event in integrity}))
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
            self.assertTrue(set(event["context_finding_ids"]) <= findings.keys())
            if event["kind"] == "authentication":
                self.assertIn(tuple(event[field] for field in fields), source_events)
                self.assertNotIn("attack_type", event)
                for finding_id in event["finding_ids"]:
                    finding = findings[finding_id]
                    self.assertEqual(event["host"], finding["host"])
                    evidence = finding["evidence"]
                    self.assertIn(event["source_ip"], evidence.get("source_ips", [evidence.get("source_ip")]))
                    if finding["rule_id"] in BASELINE_FIELDS:
                        field = BASELINE_FIELDS[finding["rule_id"]]
                        self.assertEqual(event["timestamp"], finding["timestamp"])
                        self.assertEqual(event[field], evidence[field])
                        self.assertEqual(event["status"], "success")
                for finding_id in event["context_finding_ids"]:
                    finding = findings[finding_id]
                    evidence = finding["evidence"]
                    field = BASELINE_FIELDS[finding["rule_id"]]
                    self.assertEqual(event["host"], finding["host"])
                    self.assertEqual(event["username"], evidence["username"])
                    self.assertEqual(event["status"], "success")
                    self.assertLess(event["timestamp"], finding["timestamp"])
                    self.assertGreaterEqual(event["timestamp"], evidence["baseline_start"])
                    self.assertIn(event[field].lower(), evidence["prior_values"])
            else:
                self.assertFalse(Path(event["path"]).is_absolute())
                self.assertNotIn("..", event["path"].split("/"))

        for finding in findings.values():
            if finding["rule_id"] in BASELINE_FIELDS:
                contexts = [event for event in events if finding["finding_id"] in event["context_finding_ids"]]
                self.assertEqual(len(contexts), min(BASELINE_CONTEXT_LIMIT, finding["evidence"]["prior_known_successes"]))

    def test_advanced_rules_and_potential_attack_mappings(self):
        findings = self.payload["findings"]
        self.assertTrue(self.payload["detection_config"]["advanced"])
        self.assertEqual(self.payload["overview"]["authentication_events"], 50091)
        self.assertEqual(len(findings), 19)
        self.assertTrue({"AUTH-004", "AUTH-005", "AUTH-006", "AUTH-007"} <= {finding["rule_id"] for finding in findings})
        for finding in findings:
            if finding["source"] == "file_integrity":
                self.assertEqual(finding["mitre_attack"], [])
            else:
                self.assertTrue(finding["mitre_attack"])
                self.assertTrue(all(mapping["relationship"] == "potential" for mapping in finding["mitre_attack"]))

    def test_classic_profile_remains_available(self):
        site = build_site(Path(self.temporary.name) / "classic", advanced=False)
        payload = load_site_data(site)
        self.assertEqual(payload["dataset"]["profile"], "classic")
        self.assertFalse(payload["detection_config"]["advanced"])
        self.assertEqual(payload["overview"]["authentication_events"], 50064)
        self.assertEqual(len(payload["findings"]), 9)
        self.assertFalse({"AUTH-004", "AUTH-005", "AUTH-006", "AUTH-007"} & {finding["rule_id"] for finding in payload["findings"]})

    def test_blue_palette_matches_project_family(self):
        styles = (self.site / "styles.css").read_text(encoding="utf-8").lower()
        self.assertIn("--accent: #6492ff;", styles)
        self.assertIn("--accent-text: #a8c1ff;", styles)
        for old_accent in ("#50e1c3", "#183c3d", "#153038", "#55d9c4", "#287e83", "#56c7bf"):
            self.assertNotIn(old_accent, styles)
        self.assertRegex(styles, r"\.badge\.success\s*\{[^}]*color:\s*var\(--success\)")

    def test_bundled_typography_and_licenses(self):
        source = Path(__file__).resolve().parents[1] / "web"
        for name in FONT_ASSETS:
            with self.subTest(asset=name):
                asset = (self.site / name).read_bytes()
                if name.endswith(".woff2"):
                    self.assertEqual(asset, (source / name).read_bytes())
                    self.assertTrue(asset.startswith(b"wOF2"))
                else:
                    self.assertEqual(asset.decode("utf-8"), (source / name).read_text(encoding="utf-8"))
                    self.assertNotIn(b"\r\n", asset)
                    self.assertIn("SIL Open Font License, Version 1.1", asset.decode("utf-8"))

        styles = (self.site / "styles.css").read_text(encoding="utf-8").lower()
        self.assertRegex(styles, r"font-family:\s*['\"]?space grotesk['\"]?")
        self.assertRegex(styles, r"font-family:\s*['\"]?manrope['\"]?")
        for name in ("space-grotesk.woff2", "manrope.woff2"):
            self.assertRegex(styles, rf"url\(\s*['\"]?(?:\./)?fonts/{name}")

    def test_design_uses_flat_surfaces_and_reduced_motion(self):
        styles = (self.site / "styles.css").read_text(encoding="utf-8").lower()
        for token in ("--paper:", "--ink:", "--surface:", "--accent:"):
            self.assertIn(token, styles)
        self.assertNotRegex(styles, r"(?:linear|radial|conic)-gradient\(")
        self.assertNotIn("backdrop-filter", styles)
        self.assertNotIn("box-shadow", styles)
        self.assertIn("prefers-reduced-motion: reduce", styles)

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

    def test_top_navigation_and_github_mark(self):
        markup = (self.site / "index.html").read_text(encoding="utf-8")
        self.assertIn('<header class="site-header">', markup)
        self.assertIn('id="page-menu"', markup)
        self.assertNotIn('class="sidebar"', markup)
        self.assertIn('href="https://github.com/RipLiquid/AuthWatch" aria-label="GitHub repository"', markup)
        self.assertIn('<svg class="github-mark"', markup)
        for section in ("overview", "investigate", "events", "reports"):
            self.assertIn(f'href="#{section}" class="nav-link', markup)

    def test_build_refuses_unrelated_existing_files(self):
        destination = Path(self.temporary.name) / "unrelated"
        destination.mkdir()
        unrelated = destination / "important.txt"
        unrelated.write_text("preserve this file", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "Unexpected file"):
            build_site(destination)
        self.assertEqual(unrelated.read_text(encoding="utf-8"), "preserve this file")

    def test_build_refuses_unlisted_font_files(self):
        destination = Path(self.temporary.name) / "unknown-font"
        (destination / "fonts").mkdir(parents=True)
        extra = destination / "fonts" / "unlisted.woff2"
        extra.write_bytes(b"preserve this file")
        with self.assertRaisesRegex(ValueError, "Unexpected file"):
            build_site(destination)
        self.assertEqual(extra.read_bytes(), b"preserve this file")

    def test_repeated_build_is_deterministic(self):
        hashes = {name: hashlib.sha256((self.site / name).read_bytes()).hexdigest() for name in PUBLIC_FILES}
        build_site(self.site)
        self.assertEqual({name: hashlib.sha256((self.site / name).read_bytes()).hexdigest()
                          for name in PUBLIC_FILES}, hashes)


if __name__ == "__main__":
    unittest.main()
