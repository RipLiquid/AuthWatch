# AuthWatch

[![CI](https://github.com/RipLiquid/AuthWatch/actions/workflows/ci.yml/badge.svg)](https://github.com/RipLiquid/AuthWatch/actions/workflows/ci.yml)

AuthWatch is a security monitoring lab for authentication threat detection, SHA-256 file integrity monitoring, and correlated investigations using Python, SQLite, and Splunk.

**[Live SOC Explorer](https://ripliquid.github.io/AuthWatch/)** · [Latest release](https://github.com/RipLiquid/AuthWatch/releases/latest)

Explore 50,091 synthetic sign-ins and 19 security findings through interactive filters, investigation timelines, and downloadable reports.

## Features

- Configurable detections for brute force, distributed guessing, suspected password spraying and credential stuffing, possible account compromise, and unusual login locations or devices, with potential MITRE ATT&CK mappings.
- File integrity baselines, scheduled scans, and same-host correlation with suspicious sign-ins.
- Authentication log imports from JSONL, Windows Event XML, Microsoft Entra, and OpenSSH.
- Structured security reports and reproducible detection evaluation.

## Run locally

Requires Python 3.12 or newer. Install the wheel from the [latest release](https://github.com/RipLiquid/AuthWatch/releases/latest) or build from source.

```bash
git clone https://github.com/RipLiquid/AuthWatch.git
cd AuthWatch
python -m pip install .
authwatch demo --advanced
```

Run `authwatch --help` for the available commands, or `authwatch evaluate --advanced` to reproduce the synthetic detection benchmark.

## Documentation

- [Detection rules](docs/detections/) and [evaluation](docs/detections/reliability-evaluation.md)
- [Authentication log imports](docs/log-import.md)
- [File integrity](docs/file-integrity.md) and [scheduled monitoring](docs/monitoring.md)
- [SOC Explorer](docs/explorer.md) and [Splunk setup](docs/splunk-setup.md)
- [Validation](docs/VALIDATION.md), [security review](docs/SECURITY_REVIEW.md), and [changelog](CHANGELOG.md)

The public demo uses synthetic data. AuthWatch is licensed under [MIT](LICENSE). See the [security policy](SECURITY.md) for vulnerability reporting.
