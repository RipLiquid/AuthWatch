# Changelog

## 1.3.0 — Advanced detection and monitoring

- Optional password-spraying, distributed guessing, unfamiliar login country and unfamiliar reported device rules, with configurable thresholds and historical baselines.
- Potential MITRE ATT&CK technique mappings in structured findings.
- Advanced synthetic demo with 50,091 authentication events and 19 findings, and expanded seeded evaluation of 75 scenarios across seven authentication rules. The core demo and 42-scenario evaluation remain available.
- Offline log adapters for native JSONL, Windows Event XML, Microsoft Entra sign-in JSON and timestamped OpenSSH logs.
- Repeated file integrity monitoring with persistent observation state, recoverable exports and optional direct SQLite ingestion.
- SOC Explorer support for the advanced lab and its investigation evidence.
- Expanded CI evidence and installed-package checks for the advanced workflow, log import and monitor.

## 1.2.0 — SOC Explorer

- Interactive browser SOC Explorer with authentication totals and trends, finding filters, evidence details and linked investigation timelines.
- Searchable investigation-event subset with full synthetic authentication CSV, integrity JSONL and detection-report JSON downloads.
- Offline static site built from the integrated synthetic demo with an exact publication allowlist, restrictive Content Security Policy and SHA-256 file manifest.
- Deterministic site build and tests that reconcile displayed evidence and counts against the published synthetic data.
- GitHub Pages publication from reviewed main, plus local source builds and inclusion of the website source and build tool in the source distribution.

## 1.1.0 — Detection reliability and packaged workflows

- Installable AuthWatch CLI and `python -m authwatch` entry point. Python source script commands remain available.
- File integrity baselines and scans adapted from HashGuard, with SHA-256 evidence and standalone integrity ingestion.
- Same-host correlations between possible account compromise and observed file changes within a configurable time window.
- Configurable rolling authentication detections with an SQL query catalog shared by the runtime and investigation examples.
- Repeatable synthetic evaluation with configurable seeds and machine-readable results.
- Integrated authentication and integrity demo, documented event formats, and Splunk Dashboard Studio source.
- MIT license, private reporting instructions, documented security review and validation workflow.
- Pinned CI actions, Windows and Ubuntu tests, redacted secret scanning, and verified source ZIP, wheel, sdist and SHA-256 release checksums.

## 1.0.0 — Authentication monitoring lab

- Synthetic sign-in dataset, SQLite ingestion, brute force, credential stuffing and possible account compromise searches.
- Splunk dashboard and local Python pipeline with CI and release ZIP.
