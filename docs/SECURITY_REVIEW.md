# AuthWatch security review

## Scope and trust boundaries

AuthWatch 1.3 includes a local Python and SQLite application and a static synthetic-data SOC Explorer. The local application exposes command-line entry points for generating input, importing supported authentication log exports, polling file baselines and reporting findings. The runtime uses the Python standard library. Splunk import and dashboard setup are optional, manual operations in an independently administered Splunk environment.

The synthetic examples use private and documentation-only IP ranges and a temporary directory that contains disposable files. Authentication CSV, integrity JSONL, baselines, SQLite databases and findings reports reside on the machine running AuthWatch. These artifacts can describe accounts, hosts, file paths and content hashes. Restrict access to them and publish only synthetic fixtures.

The public SOC Explorer is a separate read-only static site generated in a fresh temporary workspace using the advanced integrated synthetic demo. The builder uses a fixed publication allowlist consisting of UI assets, generated aggregate and evidence data, three synthetic downloads and a manifest. Imported real authentication records, generated databases, baselines, monitored files and local `data/` contents remain outside the published artifact.

## Controls and remaining risks

| Surface | Current control and remaining risk |
|---|---|
| SQLite ingestion | Input fields are inserted through parameterized statements. The importer checks the integrity-event schema, normalized paths, timestamps, digest format and event ID, and applies database updates in a transaction. AuthWatch trusts the provenance of telemetry supplied by the operator. |
| Offline log adapters | Supported JSONL, Windows Event XML, Microsoft Entra sign-in JSON and OpenSSH text exports are parsed locally. The adapter normalizes timestamps and IP addresses, writes the output CSV through a temporary file, rejects XML document types and marks imported records `unlabeled`. Operator-provided source records can be incomplete, duplicated or inaccurate. |
| Monitored paths | The file scanner requires a canonical directory and stores relative paths. It rejects links, reparse points and nonregular files, checks for changes during scans, and writes baselines and reports outside the monitored root. Concurrent filesystem changes and untrusted operators can still affect a snapshot. |
| Polling monitor | The monitor locks the output state, checks for linked lock/state/database files, and persists pending observations before export and optional database import. Recovery requires the same database destination. Access-controlled baseline and output directories remain important, and scheduled scans may miss changes that occur and revert between observations. |
| Baseline integrity | Existing baselines require explicit replacement. SHA-256 digests measure changes against a baseline. Preserve the baseline in an access-controlled location because a user who can rewrite the baseline can obscure changes. |
| Structured findings | Stable identifiers and parameterized detection queries support repeatable analysis. Event and finding identifiers are hashes of data fields and are reproducibility aids rather than authenticated telemetry or signed evidence. |
| Correlation | A file observation must occur within the configured interval after a suspicious success on the same known host. Correlation indicates temporal proximity of observations. The scan timestamp does not establish when, by whom, or why a file changed. |
| Advanced detection | Country and device rules use reported attributes and earlier eligible successful sign-ins. Technique mappings describe potential MITRE ATT&CK associations. Shared infrastructure, legitimate travel, configuration changes and gaps in prior telemetry can create similar signals. The detector does not retrieve passwords, external geolocation or physical device identities. |
| Secret exposure | No runtime credentials are needed for the synthetic or local SQLite workflows. Generated data and build outputs are ignored by Git. CI runs redacted secret scanning against the checkout and Git history. |
| Release integrity | Workflows pin third-party action revisions, run with read-only access until the publishing job, verify extracted and installed distributions, and publish SHA-256 checksums. Checksums establish file equality with the published list. |
| Static site publication | The builder accepts an output destination and generates a fresh synthetic dataset internally, validates its fields, and refuses destinations containing unrelated files. CI verifies the exact public allowlist and content hashes. Publication uploads only the generated site through the Pages workflow. |
| Browser execution | The static Explorer has no account sessions or backend services. Bundled scripts and styles are constrained by a restrictive meta Content Security Policy that prohibits network connections. Site checks verify asset references and reject inline event handlers. Hosting configuration and response headers require separate verification. |

## Operating considerations

- Monitor directories and import telemetry only with appropriate authorization. Use synthetic or sanitized inputs for demonstrations and bug reports.
- Review log exports for duplicate or overlapping records before combining them, and preserve source context when interpreting unsuccessful login outcomes. The adapters normalize supplied telemetry and do not establish its authenticity. Open potentially sensitive normalized data using an appropriate analysis tool, and keep the CSV out of public artifacts.
- Preserve trustworthy, access-controlled baselines and retain separate scan reports when recording a series of observations. File names and hashes can be sensitive even when file contents are absent.
- Keep the polling monitor's output and database separate from the monitored directory, and retain its state when resuming the same investigation. Clean up retained scan exports according to local storage and retention requirements.
- Process telemetry in a restricted workspace with sufficient disk capacity. The lab is intended for bounded, local inputs and does not provide isolation or quotas for hostile datasets.
- Review detection findings together with identity, endpoint, process and deployment records before attributing activity to an actor or taking containment action.
- Validate Splunk search and dashboard configuration in an authorized test instance. The local test suite does not exercise a production Splunk environment.
- Publish only the verified `site-dist/` output from `python tools/build_site.py` using the Pages workflow. Keep local databases and private telemetry outside public hosting. The [Explorer guide](explorer.md) describes the artifact boundary and local preview. Use HTTPS on the public origin and verify its response headers when hosting elsewhere.

The automated checks and synthetic evaluation documented in [VALIDATION.md](VALIDATION.md) provide repeatable evidence for the intended lab scenarios. They are a point-in-time review of repository behaviour, and additional use cases such as persistent service hosting, multi-user access or remote live log collection require their own review.

The repository controls follow the maintainer's existing [ARCES publication review](https://github.com/RipLiquid/ARCES/blob/main/docs/SECURITY_REVIEW.md) and [CloudOps security review](https://github.com/RipLiquid/CloudOps/blob/main/docs/SECURITY_REVIEW.md).
