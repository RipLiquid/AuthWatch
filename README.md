# AuthWatch

[![AuthWatch CI](https://github.com/RipLiquid/AuthWatch/actions/workflows/ci.yml/badge.svg)](https://github.com/RipLiquid/AuthWatch/actions/workflows/ci.yml)

AuthWatch is a security monitoring lab that combines authentication analysis with SHA-256 file integrity monitoring. It analyzes suspicious sign-ins, identifies changed files, and correlates suspicious successful logins with later file-change observations on the same host. Import supported authentication log exports or explore a reproducible synthetic investigation through SQLite, the SOC Explorer, and Splunk.

**[Open the AuthWatch SOC Explorer](https://ripliquid.github.io/AuthWatch/)** to investigate the integrated synthetic demo in your browser.

## Quick start

Install using Python 3.12 or newer from a repository checkout.

```bash
git clone https://github.com/RipLiquid/AuthWatch.git
cd AuthWatch
python -m pip install .
authwatch demo --advanced --output-dir data/advanced_demo
authwatch evaluate --advanced --seeds 42 43 44 --output data/advanced_evaluation.json
```

You can also install a wheel from [GitHub Releases](https://github.com/RipLiquid/AuthWatch/releases). See [release verification](docs/VALIDATION.md#validate-released-artifacts). AuthWatch requires no third-party runtime libraries, and the same interface is available using `python -m authwatch`. Generated data defaults to the current working directory under `data/` when using the installed command.

| Command | Purpose |
|---|---|
| `authwatch generate` | Generate synthetic authentication events |
| `authwatch ingest` | Load authentication or file integrity events into SQLite |
| `authwatch import-logs` | Normalize supported offline authentication log exports |
| `authwatch detect` | Run detection and correlation rules |
| `authwatch integrity baseline` | Record a trusted file snapshot |
| `authwatch integrity scan` | Compare files against a snapshot |
| `authwatch monitor` | Poll a trusted baseline and export newly observed differences |
| `authwatch demo` | Create the integrated synthetic investigation |
| `authwatch evaluate` | Measure detection results against seeded ground truth |

Use `authwatch COMMAND --help` for command-specific options. The core synthetic profile and original three authentication rules remain the defaults. Request the expanded profile and seven authentication rules with `--advanced`. Existing Python script entry points remain available as described in [Running AuthWatch](#running-authwatch).

---

## SOC Explorer

Explore authentication activity, filter findings, inspect evidence and correlation timelines, and search source events through the [interactive SOC Explorer](https://ripliquid.github.io/AuthWatch/). The public dashboard uses the freshly generated advanced synthetic profile and offers the complete CSV, JSONL and JSON report for download. Findings include potential MITRE ATT&CK associations and historical context for country and device anomalies.

To build an offline copy from the repository checkout or extracted source release:

```bash
python tools/build_site.py
```

Open `site-dist/index.html` in your browser. Use `python tools/build_site.py --classic` to build the original core synthetic profile. See the [Explorer guide](docs/explorer.md) for investigation features, publication details and verification.

## Splunk Dashboard

![AuthWatch SOC Dashboard](images/authwatch_soc_dashboard.png)

*Splunk Dashboard Studio shows sign-in volume, failed-login trends, source IPs, and detection results.*

---

## Key Features

- Generate 50,064 core or 50,091 advanced synthetic sign-in events and store them in SQLite.
- Run configurable rolling-window detections for brute force, multi-account failures, and failed-to-success login sequences.
- Enable password spraying, distributed password guessing, unfamiliar login countries and unfamiliar reported device identifiers, with potential MITRE ATT&CK technique mappings.
- Import native JSONL, Windows Event XML, Microsoft Entra sign-in JSON and timestamped OpenSSH log exports.
- Create a SHA-256 file baseline and scan for modified, new, and deleted files.
- Poll file integrity baselines continuously and resume observation tracking across restarts.
- Correlate file-change observations within 30 minutes of a suspicious successful login on the same host (configurable).
- Export authentication, integrity, and correlation findings as JSON for investigation.
- Evaluate core and advanced detection results against 42 or 75 independently seeded synthetic scenarios.
- Explore the synthetic investigation in an offline browser dashboard with evidence timelines, filtering and report downloads.
- Inspect authentication trends, failed-login sources, and detection results in the Splunk dashboard.

---

## Technologies

- **Python** generates events, scans file integrity, loads the database, and runs the tests.
- **SQLite and SQL** support local analysis.
- **Splunk Enterprise and SPL** power the dashboard and detections.
- **HTML, CSS and JavaScript** power the offline SOC Explorer.
- **GitHub Actions** runs CI and packages releases.

---

## Project Architecture

[The Python generator](src/generate_logs.py) writes synthetic sign-ins to CSV. [The integrity scanner](src/integrity_checker.py) compares a monitored directory to a saved SHA-256 baseline and writes changes to JSONL. [The SQLite loader](src/init_db.py) imports both event streams into one database. The [detection runner](src/run_detections.py) reports individual detections and same-host correlations. The files can also be imported into Splunk using the [setup guide](docs/splunk-setup.md).

The [log adapter](src/log_import.py) also produces normalized authentication CSV from supported offline log exports. The [polling monitor](src/monitor.py) repeatedly compares a trusted baseline, stores observation state, and can feed new integrity observations directly into SQLite.

The [Explorer builder](tools/build_site.py) runs the integrated synthetic demo in isolation and creates the read-only static dashboard and its download files.

```mermaid
flowchart LR
    A[Synthetic sign-ins] --> B[Authentication CSV]
    K[Supported authentication log exports] --> B
    C[Monitored sample directory] --> D[SHA-256 baseline and scan]
    D --> E[File changes JSONL]
    D --> L[Polling monitor]
    L --> E
    B --> F[SQLite]
    E --> F
    F --> G[Detection and correlation]
    G --> H[Terminal and JSON findings]
    B --> I[Splunk]
    E --> I
```

## Integrated demo

From a fresh checkout, run:

```bash
python src/demo_integrated.py
```

The demo creates synthetic sign-ins, establishes a baseline of a sample directory, simulates file changes, and runs the combined pipeline. Review the report at `data/integrity_demo/findings.json` and the separate SQLite database at `data/integrity_demo/authwatch.db`.

The simulated compromised sign-in occurs on `auth-server-01` at `02:19:05`. The scan at `02:20:00` observes a modified `auth-service.conf`, a deleted `review.marker`, and a new `unexpected.txt`. Each observed change correlates with the suspicious sign-in 55 seconds earlier. See [File integrity monitoring](docs/file-integrity.md) and [Authentication and file integrity correlation](docs/detections/authentication-file-integrity-correlation.md) for individual commands, event fields, and investigation examples.

To generate the advanced scenario independently of the core demo, run:

```bash
authwatch demo --advanced --output-dir data/advanced_demo
authwatch detect --advanced --database data/advanced_demo/authwatch.db --json
```

The advanced fixture contains 50,091 authentication events and three file integrity observations. Its default report contains 19 findings, including all seven authentication rule IDs, three file observations and three correlated findings. Examine the actual evidence and potential technique mappings in `data/advanced_demo/findings.json`.

---

## Project Structure

```text
AuthWatch/
├── .github/
│   └── workflows/
│       ├── ci.yml
│       ├── release.yml
│       └── pages.yml
│
├── images/
│   ├── authwatch_soc_dashboard.png
│   ├── authwatch_detections.png
│   └── splunk_portal.png
│
├── sql/
│   └── detection_queries.sql
│
├── docs/
│   ├── detections/
│   ├── explorer.md
│   ├── file-integrity.md
│   ├── log-import.md
│   ├── monitoring.md
│   ├── SECURITY_REVIEW.md
│   ├── VALIDATION.md
│   └── splunk-setup.md
│
├── src/
│   ├── cli.py
│   ├── demo_integrated.py
│   ├── evaluation.py
│   ├── generate_logs.py
│   ├── init_db.py
│   ├── integrity_checker.py
│   ├── log_import.py
│   ├── monitor.py
│   └── run_detections.py
│
├── tests/
├── tools/
│   └── build_site.py
├── web/
│
├── .gitignore
├── pyproject.toml
├── LICENSE
├── SECURITY.md
├── CHANGELOG.md
└── README.md
```

The `data/` directory is created locally when the project runs.

Generated files such as:

```text
data/authentication_logs.csv
data/authwatch.db
data/integrity_demo/
```

are excluded from version control because they can be recreated using the included Python scripts. Keep all private input logs, baselines, and file-change reports outside version control as well.

---

# Dataset

The generator creates **50,064 synthetic authentication events** with its default seed of 42, covering normal sign-ins and simulated suspicious activity. The advanced profile adds 27 events for a total of 50,091. Each CSV row records a timestamp, username, source IP, country, event type, status, device, an attack label, and the monitored host. Existing CSV files with no host can still be loaded for authentication-only detection. Select the seed and normal-event count with `authwatch generate --seed SEED --normal-count COUNT` or add `--advanced` to include the additional scenarios.

The attack label is ground truth for validation. The SQL and SPL detectors use observed login behavior such as failed attempts within a time window, the number of distinct accounts, and failures followed by a success.

---

# Threat Detection

## 1. Brute-Force Detection

Flag five or more failed sign-ins for the same host, username, and source IP within a rolling 30-minute window by default. In the synthetic example, admin has 30 failures from 198.51.100.41.

[View the SPL search](docs/detections/brute-force.md).

---

## 2. Credential-Stuffing Detection

Flag failed attempts against five or more distinct usernames on one host from one source IP within a rolling 30-minute window by default. The synthetic example has 30 failures across 10 accounts. This pattern provides evidence of possible credential stuffing or password spraying.

[View the SPL search](docs/detections/credential-stuffing.md).

---

## 3. Possible Account Compromise

Flag a successful login preceded by at least five failures for the same host, username, and source IP within 30 minutes by default. In the synthetic example, the success follows the last of 30 failures by 13 seconds.

[View the SPL search](docs/detections/possible-account-compromise.md).

---

## 4. File Integrity Monitoring

Detect modified, new, and deleted files by comparing saved SHA-256 hashes to the current state of a monitored directory. Each change records a host, relative path, observation time, type of change, and previous and current hashes where applicable.

[View the file integrity guide](docs/file-integrity.md).

---

## 5. Authentication and File Integrity Correlation

Flag a file integrity change observed strictly after a suspicious successful login within a configurable 30-minute default window on the same known host. This provides evidence for an investigation of possible post-login activity. A matching host and time window cannot establish that the login caused the file change.

[View the correlation guide](docs/detections/authentication-file-integrity-correlation.md).

## Advanced authentication rules

`authwatch detect --advanced` also enables these four rules.

| Rule | Default signal | Details |
|---|---|---|
| AUTH-004 | At least five targeted accounts, with at most two failures per account, from the same source and host within 30 minutes | [Suspected password spraying](docs/detections/password-spraying.md) |
| AUTH-005 | At least five failures against the same account and host from at least three source IPs within 30 minutes | [Distributed password guessing](docs/detections/distributed-guessing.md) |
| AUTH-006 | A successful login from a reported country absent from at least five earlier known-country successes within 30 days | [Unusual login country](docs/detections/unusual-login-country.md) |
| AUTH-007 | A successful login from a reported device identifier absent from at least five earlier known-device successes within 30 days | [Unfamiliar device](docs/detections/unfamiliar-device.md) |

The JSON findings include potential MITRE ATT&CK associations. Login outcomes can indicate password-guessing or valid-account abuse patterns. Analysts need additional evidence to establish attempted password reuse, stolen credentials, physical location or hardware identity. See [rule configuration and evaluation](docs/detections/reliability-evaluation.md#advanced-evaluation).

---

# Detection Results

![AuthWatch Threat Detections](images/authwatch_detections.png)

The core synthetic profile identifies three suspicious authentication patterns:

| Detection | Source IP | Target | Result |
|---|---|---|---|
| Brute Force | `198.51.100.41` | `admin` | 30 failed attempts |
| Credential Stuffing | `203.0.113.80` | 10 accounts | 30 failed attempts |
| Possible Account Compromise | `198.51.100.41` | `admin` | 30 failures followed by successful authentication |

---

# SOC Dashboard

The AuthWatch SOC Dashboard was created using **Splunk Dashboard Studio**.

The dashboard provides both high-level security metrics and detailed detection results.

## Authentication Overview

The dashboard displays:

```text
Total Authentication Events: 50,064

Successful Logins: 48,008

Failed Logins: 2,056
```

---

## Authentication Activity

The dashboard visualizes:

- Total authentication activity over time
- Successful authentication activity
- Failed authentication activity
- Failed-login trends
- Authentication spikes

These visualizations provide context for investigating unusual authentication behaviour.

---

## Failed Login Sources

A horizontal bar chart compares failed authentication activity across source IP addresses.

An important observation from the dataset is that some legitimate internal IP addresses accumulate more failed logins over the entire dataset than the simulated attacker IPs.

This demonstrates why **raw failed-login counts alone are not sufficient for reliable threat detection**.

AuthWatch therefore combines multiple behavioural indicators:

```text
Time Window
     +
Source IP
     +
Username
     +
Distinct Accounts
     +
Authentication Status
     +
Event Sequence
```

This reduces false positives and produces more meaningful security detections.

---

## Threat Detection Panels

The dashboard contains dedicated investigation tables for:

- Brute-Force Detection
- Credential-Stuffing Detection
- Possible Account Compromise

These panels allow an analyst to quickly identify:

```text
When the activity occurred
Which source IP generated it
Which account was targeted
How many failures occurred
Whether a successful authentication followed
```

---

# Splunk Configuration

Import the generated CSV and optional integrity JSONL into the `authwatch` index using the distinct `authwatch:authentication` and `authwatch:file_integrity` source types. [Splunk setup](docs/splunk-setup.md) lists the field and timestamp settings and links to example searches. The dashboard screenshot above shows the authentication-only dashboard.

---

# SQL Analysis

[Detection queries](sql/detection_queries.sql) analyze the same synthetic sign-ins in SQLite. The named query catalog is also bundled in the Python distributions and loaded by the detection runner. Adjust the thresholds and windows to experiment with detection sensitivity. For example:

```bash
authwatch detect --window-minutes 30 --brute-force-threshold 8 --output data/findings.json
```

The local detection runner prints the results for brute force, multi-account failures, and possible account compromise, along with file integrity changes and correlations when those events have been loaded. The JSON report includes the detection configuration for reproducibility.

---

# Automated Testing

AuthWatch includes automated tests using Python's built-in `unittest` framework.

The test suite validates the expected security behaviour of the pipeline.

The suite checks the authentication pipeline, expected detection results, file baselines and changes, and the integration between authentication findings and file integrity events.

Run the tests locally using:

```bash
python -m unittest discover -s tests -v
```

Reproduce the synthetic evaluation with `python src/evaluation.py --seeds 42 43 44 --output data/evaluation.json`. See [validation](docs/VALIDATION.md) for expected demo results, checks and the scope of the evaluation.

For the expanded benchmark, run `authwatch evaluate --advanced --seeds 42 43 44 --output data/advanced_evaluation.json`. The two evaluation profiles score their selected rules against 42 and 75 controlled scenarios respectively.

---

# Continuous Integration and Releases

[CI](.github/workflows/ci.yml) runs the authentication-only pipeline, the integrated demo, tests and evaluation on Ubuntu and Windows with Python 3.12, 3.13, and 3.14 on pushes and pull requests targeting main. It tests wheel and source-distribution installation outside the checkout and runs redacted secret scanning.

The [Pages workflow](.github/workflows/pages.yml) tests and builds the public SOC Explorer from fresh synthetic data. The published artifact is limited to the generated static site and its synthetic downloads.

The [release workflow](.github/workflows/release.yml) checks the version tag, verifies the extracted ZIP and installed Python distributions, and publishes the source ZIP, wheel, sdist and SHA-256 checksums to GitHub Releases. See the [changelog](CHANGELOG.md) for version history.

---

# Running AuthWatch

Use Python 3.12, 3.13, or 3.14 and run these commands from a terminal.

```bash
git clone https://github.com/RipLiquid/AuthWatch.git
cd AuthWatch
python src/generate_logs.py
python src/init_db.py
python src/run_detections.py
python -m unittest discover -s tests -v
```

The generator writes `data/authentication_logs.csv`, and the loader writes `data/authwatch.db`. The detection runner prints its findings in the terminal. To include file integrity events from a scan and export a report, run:

```bash
python src/init_db.py --integrity-events data/file_changes.jsonl
python src/run_detections.py --output data/findings.json
```

See the [file integrity guide](docs/file-integrity.md) for the baseline and scan commands. Use `--json` with `run_detections.py` for JSON on standard output. Both `init_db.py` and `run_detections.py` support `--database PATH` for an isolated database, and the loader accepts `--auth-csv PATH` for a different CSV file.

## Import logs and monitor files

Normalize authorized offline exports before loading them into a separate database. For a native JSONL export:

```bash
authwatch import-logs --format native-jsonl --input authentication.jsonl --output data/imported.csv
authwatch ingest --auth-csv data/imported.csv --database data/imported.db
authwatch detect --advanced --database data/imported.db --json
```

The [log import guide](docs/log-import.md) also describes Windows XML, Microsoft Entra JSON, and OpenSSH inputs, field mappings, and normalization limits.

For repeated monitoring of an existing directory you own or are authorized to monitor, create a trusted baseline and run:

```bash
authwatch integrity baseline --directory data/sample --baseline data/baseline.json --host lab-host
authwatch monitor --directory data/sample --baseline data/baseline.json --output-dir data/monitor --interval-seconds 60 --count 3 --database data/imported.db
```

The monitor retains state across scans and restarts and exports only newly observed differences. Omit `--count` to continue until interrupted. See [Automated file integrity monitoring](docs/monitoring.md).

---

# Synthetic Data and Safety

The included authentication and file-change demonstrations use **synthetic** data generated for educational and portfolio purposes.

No real:

- User accounts
- Passwords
- Credentials
- Enterprise authentication systems
- Production systems
- Attack infrastructure

are used.

The project uses private and documentation-only IP address ranges to avoid representing real-world attack infrastructure.

The integrity scanner should be used on directories you own or have permission to monitor. It records relative paths and SHA-256 hashes without storing file contents in event reports. Baselines additionally contain the monitored root and host name. Store these files securely, since names and hashes may still disclose sensitive information. A file-change timestamp records when the scan observed the change and may be later than the actual modification. A baseline represents one snapshot and should be reviewed before replacement.

The lab provides local detection and correlation over available observations. Scan results and possible compromise findings require analyst review. Authentication detections depend on configured windows and thresholds, available telemetry and accurate host identifiers. See the [security review](docs/SECURITY_REVIEW.md) for the trust boundaries and known limitations.

Imported authentication exports can contain private account names, addresses and device identifiers. Protect the normalized CSV and local database. The public SOC Explorer rebuilds exclusively from the synthetic profile. Country and device novelty depend on reported attributes and available prior successful logins. Monitor scans can miss changes that occur and disappear between observations.

The native file integrity component is adapted from RipLiquid's HashGuard project.

AuthWatch is licensed under [MIT](LICENSE). For private security reporting, see [SECURITY.md](SECURITY.md).

---

# Core demo results

AuthWatch successfully processes:

```text
50,064 Authentication Events
```

and identifies:

### Brute Force

```text
198.51.100.41
        |
        v
      admin
        |
        v
30 Failed Attempts
```

### Credential Stuffing

```text
203.0.113.80
        |
        v
10 Accounts Targeted
        |
        v
30 Failed Attempts
```

### Possible Account Compromise

```text
198.51.100.41
        |
        v
      admin
        |
        v
30 Failed Attempts
        |
        v
Successful Authentication
13 Seconds Later
```

The same attack behaviours can be analyzed through both:

```text
SQL / SQLite
     +
Splunk / SPL
```

and the complete Python pipeline is automatically validated through GitHub Actions.

---
