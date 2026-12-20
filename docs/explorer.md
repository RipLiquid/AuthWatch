# AuthWatch SOC Explorer

The SOC Explorer is a read-only browser dashboard generated from a fresh run of the AuthWatch synthetic authentication and file-integrity lab. The published site showcases the advanced profile, including password spraying, distributed guessing, unusual reported countries and device identifiers. The site works offline after building and requires only a browser to view.

## Build and open

From the repository root with Python on your PATH:

```bash
python tools/build_site.py
```

Open `site-dist/index.html` directly in a modern browser. To preview over HTTP, run:

```bash
python -m http.server 8000 --bind 127.0.0.1 --directory site-dist
```

Then visit `http://127.0.0.1:8000/`. Keep the entire generated `site-dist/` directory together. A build destination can also be selected with `--output PATH`. The builder refuses to write into a directory containing unrelated files.

The default build uses the advanced synthetic profile (also selectable with `--advanced`), which contains 50,091 authentication records, three integrity observations and 19 detector findings with the default configuration. To view the original profile of 50,064 authentication records and nine findings, build it into a separate directory:

```bash
python tools/build_site.py --classic --output site-classic
```

## Investigate

Use the top navigation to switch between dashboard sections. On smaller screens, the Pages menu contains the same section links.

- **Overview** shows the actual authentication totals, success/failure ratio, number of detection findings and number of observed file changes. Toggle the daily chart between failed sign-ins and all events. The daily data table gives the underlying counts.
- **Investigations** shows each finding emitted by the Python/SQLite detector, with filters for severity, source, rule and potential MITRE ATT&CK technique. Select any row to view its evidence, ATT&CK mappings where available, and a chronological timeline. Correlation findings link to their parent authentication and integrity findings.
- **Event explorer** displays actual events matching the displayed authentication finding evidence, a bounded sample of prior baseline context, and every synthetic file integrity observation. Search accounts, hosts, paths, status, IP addresses, reported country or device values. The event table is an investigation subset with synthetic attack labels omitted during investigation.
- **Reports & methods** links to the complete generated authentication CSV (including the synthetic validation labels), all file change events in JSONL, the structured detector report, and the artifact manifest. All timestamps are UTC.

Daily aggregates and failed-source totals use every generated authentication event. Rolling-rule timelines include matching source events from the relevant evidence episode for the source IP, host and account where applicable. The distributed rule includes multiple matching source IPs. Unusual country and unfamiliar device timelines include the observed success and up to five most recent qualifying prior successes, explicitly marked as baseline context. The detector's structured evidence records the full prior-success count and prior known values. The timeline for correlation includes the linked suspicious sign-in and file observation. File scan timestamps indicate when differences were observed. ATT&CK mappings are potential behavioral associations to inform investigation.

## Publication

The builder invokes the integrated synthetic demo in an isolated temporary directory and packages only the static UI, its bundled font files and licenses, generated aggregate/evidence data, three explicitly allowlisted synthetic downloads, and the manifest. There is no input option for external event files. The local project `data/` directory, database, baseline, monitored directory, absolute machine paths, and repository source tree are excluded.

The Explorer uses locally bundled Space Grotesk and Manrope, as used in ORGANized-Records, with the shared ARCES blue accent. Both fonts retain their SIL Open Font License texts in `web/fonts/`. A restrictive Content Security Policy permits the bundled scripts, styles and fonts and prohibits network connections. The manifest records SHA-256 checksums of the public files for reproducibility. The page respects the browser's reduced-motion preference.

To publish on GitHub Pages, configure **Settings → Pages → Build and deployment → Source → GitHub Actions** once. The Pages workflow builds and validates the site from reviewed main, then uploads only `site-dist/`. It can also be dispatched manually from main. On another static host, publish only the generated directory and use HTTPS.

## Verification

```bash
python -m unittest discover -s tests -p test_site.py -v
node --check web/app.js
```

The tests rebuild the site from both synthetic profiles, check its exact publication allowlist, reconcile displayed aggregates and findings with the downloads, verify real source evidence and bounded baseline context, check ATT&CK mappings and the shared blue accent palette, verify manifest hashes, check for inline/external scripts, and verify deterministic output. Rebuild whenever the generated demo or detector changes.
