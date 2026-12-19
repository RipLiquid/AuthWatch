# AuthWatch SOC Explorer

The SOC Explorer is a read-only browser dashboard generated from a fresh run of the AuthWatch synthetic authentication and file-integrity lab. The site works offline after building and requires only a browser to view.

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

## Investigate

- **Overview** shows the actual authentication totals, success/failure ratio, number of detection findings and number of observed file changes. Toggle the daily chart between failed sign-ins and all events. The daily data table gives the underlying counts.
- **Investigations** shows each finding emitted by the Python/SQLite detector, with filters for severity, source and rule. Select any row to view its evidence and a chronological timeline. Correlation findings link to their parent authentication and integrity findings.
- **Event explorer** displays actual events matching the displayed authentication finding evidence and every synthetic file integrity observation. Search accounts, hosts, paths, status or IP addresses. The event table is an investigation subset, with no synthetic attack labels exposed during investigation.
- **Reports & methods** links to the complete generated authentication CSV (including the synthetic validation labels), all file change events in JSONL, the structured detector report, and the artifact manifest. All timestamps are UTC.

Daily aggregates and failed-source totals use every generated authentication event. The investigation timeline includes matching source events from the relevant evidence interval for the same source IP, host and account where applicable. It provides context; the detector's structured evidence is the authoritative rule result. The timeline for correlation includes the linked suspicious sign-in and file observation. A file scan timestamp cannot identify when the underlying file change occurred or what caused it.

## Publication

The builder invokes the integrated synthetic demo in an isolated temporary directory and packages only the three static UI assets, generated aggregate/evidence data, three explicitly allowlisted synthetic downloads, and the manifest. There is no input option for external event files. The local project `data/` directory, database, baseline, monitored directory, absolute machine paths, and repository source tree are excluded.

The browser works without third-party scripts, styles, fonts, services or telemetry. A restrictive Content Security Policy allows only the bundled scripts and styles and prohibits network connections. The manifest records SHA-256 checksums of the public files for reproducibility.

To publish on GitHub Pages, configure **Settings → Pages → Build and deployment → Source → GitHub Actions** once. The Pages workflow builds and validates the site from reviewed main, then uploads only `site-dist/`. It can also be dispatched manually from main. On another static host, publish only the generated directory and use HTTPS.

## Verification

```bash
python -m unittest discover -s tests -p test_site.py -v
node --check web/app.js
```

The tests rebuild the site from synthetic inputs, check its exact publication allowlist, reconcile displayed aggregates and findings with the downloads, confirm event evidence references, verify manifest hashes, check for inline/external scripts, and verify deterministic output. Rebuild whenever the generated demo or detector changes.
