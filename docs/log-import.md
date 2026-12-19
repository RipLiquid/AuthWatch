# Authentication log imports

AuthWatch normalizes offline log exports into the same CSV schema used by the SQLite detection engine. Imported records are marked `unlabeled` because the original source does not supply synthetic attack ground truth. The import creates a new CSV and reports how many records were accepted or skipped.

## Run an import

```bash
authwatch import-logs --format native-jsonl --input examples.jsonl --output data/imported.csv
authwatch ingest --auth-csv data/imported.csv --database data/imported.db
authwatch detect --database data/imported.db --json
```

Use the following format names with `authwatch import-logs`. The command also works from the source checkout as `python src/log_import.py`.

| Format | Input | Mapping |
|---|---|---|
| `native-jsonl` | One JSON object per line | `timestamp`, `username`, `source_ip`, `status`, optional `host`, `country`, `device` |
| `windows-xml` | One Windows Event XML `Event` or an `Events` wrapper containing namespaced events | 4624 success, 4625 failure, target user/domain, source IP address, destination computer, workstation name when available |
| `entra-json` | Microsoft Graph `signIn` array or a complete response object containing `value` | Sign-in timestamp, account, client IP, status, country code, device ID or `os:`-prefixed OS description |
| `sshd` | Text logs with an RFC3339 timestamp and hostname preceding `sshd[pid]:` | Accepted/Failed authentication messages, account, source IP, target host |

For example, a native JSON Lines record might be:

```json
{"timestamp":"2026-08-12T02:14:00Z","username":"alice","source_ip":"192.0.2.10","status":"failed","host":"lab-host","country":"CA","device":"lab-device"}
```

An OpenSSH text record might be:

```text
2026-08-12T02:14:00Z lab-host sshd[123]: Failed password for invalid user alice from 192.0.2.10 port 12345 ssh2
```

## Source notes

- Windows XML uses the documented event namespace, event IDs, and named fields. Missing network addresses are skipped because the network-based rules need a source IP. [Event 4624](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624), [Event 4625](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625)
- Entra JSON accepts completed Microsoft Graph sign-in exports. A response with `@odata.nextLink` must be collected into a complete local export first. A zero status error code is treated as successful, and nonzero codes as unsuccessful sign-in outcomes, which can include interruption or policy failures. The target physical host is unavailable in this format and remains empty, so file integrity correlation is ineligible. [Microsoft Graph signIn schema](https://learn.microsoft.com/en-us/graph/api/resources/signin?view=graph-rest-1.0)
- OpenSSH parsing supports timestamped Accepted/Failed password or other authentication-method messages. Classic syslog timestamps omit the year or offset, so export with an explicit RFC3339 timestamp first. Other messages are skipped. [MITRE ATT&CK password-guessing detection strategy](https://attack.mitre.org/detectionstrategies/DET0551/)

All timestamps are normalized to UTC, IPv4 and IPv6 addresses to their canonical form, and unavailable country or device values to `unknown`. An unknown device or location is not verification that the account changed devices or locations. The adapters use the telemetry present in the source and do not look up IP geolocation externally.

Invalid supported records fail without replacing an existing output CSV. Keep imported account names, IP addresses, device identifiers, and host names local and out of the public demo. Use separate databases when comparing distinct environments or testing with synthetic events.
