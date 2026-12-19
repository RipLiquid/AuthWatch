# Splunk setup

## Authentication events

Generate the CSV from the repository root with `python src/generate_logs.py`, or generate both streams with `python src/demo_integrated.py`. Run `python src/demo_integrated.py --advanced` to include the four advanced authentication scenarios and exercise the additional dashboard searches.

1. Import `data/authentication_logs.csv` (or `data/integrity_demo/authentication_logs.csv`) into the `authwatch` index using the `authwatch:authentication` sourcetype.
2. Set the CSV `timestamp` column as Splunk's `_time` field. Interpret the timestamp format `%Y-%m-%d %H:%M:%S` in UTC. Set the Splunk user preference timezone to UTC for consistent displayed times and rolling-window comparisons.
3. Confirm extraction of `timestamp`, `username`, `source_ip`, `country`, `event_type`, `status`, `device`, and `attack_type` from the CSV headers.
4. Store the CSV's monitored-host value in the field `authwatch_host`. Splunk also has a built-in `host` metadata field identifying the source of indexed events. Use a copy of the CSV with the final `host` header renamed to `authwatch_host` before uploading, or configure an equivalent event-field extraction. Older CSV files omit the monitored host and remain suitable for authentication-only searches.

The `attack_type` field records the generator's ground truth and is available for validating results. The detection searches use observed authentication behaviour.

## File integrity events

The integrated demo writes `data/integrity_demo/integrity_events.jsonl`, with one UTF-8 JSON object on each line. Configure a second sourcetype named `authwatch:file_integrity` in the same index.

1. Configure each JSON line as one event and set the top-level `timestamp` field as `_time`. Its UTC format is `%Y-%m-%d %H:%M:%S`.
2. Enable JSON field extraction or use `spath` explicitly in the searches below.
3. Extract the payload's `host` into `authwatch_host` explicitly, as shown in the example, to avoid accidentally using the ingestion host.
4. Confirm extraction of `event_id`, `path`, `change_type`, `previous_sha256`, and `current_sha256`.

For the synthetic compromise and file integrity correlation, both monitored-host fields must equal `auth-server-01`. The advanced authentication examples use the separate host `auth-advanced-01`.

## Saved searches and dashboard tables

For the included demo, select an absolute time range that covers August 1 through August 20, 2026 (UTC). The relevant correlation occurs on August 12. Create the following saved searches in Splunk or use the SPL for Dashboard Studio tables.

The [integrated Dashboard Studio JSON](authwatch-integrated-dashboard.json) includes authentication and integrity summaries, seven authentication investigations, a file observation table, and the correlation table. The two advanced baseline searches are intentionally scoped to `auth-advanced-01` for a bounded Splunk lab. Create a Dashboard Studio dashboard, open its source-code editor, replace the definition with the contents of that file, and save. Select an appropriate time range for the imported events. The definition follows the [Dashboard Studio source format](https://help.splunk.com/en/splunk-enterprise/create-dashboards-and-reports/dashboard-studio/10.6/source-code-editor/what-is-a-dashboard-definition). The dashboard and SPL examples require validation in Splunk; the integrated demo and automated tests exercise the local SQLite/Python pipeline.

The original authentication-only demo is shown in the [SOC dashboard screenshot](../images/authwatch_soc_dashboard.png) and [detection results screenshot](../images/authwatch_detections.png).

- [Brute-force activity](detections/brute-force.md)
- [Multi-account failures](detections/credential-stuffing.md)
- [Possible account compromise](detections/possible-account-compromise.md)
- [Suspected password spraying](detections/password-spraying.md)
- [Possible distributed guessing](detections/distributed-guessing.md)
- [Unusual login country](detections/unusual-login-country.md)
- [Unfamiliar reported device](detections/unfamiliar-device.md)
- File integrity observations, using the SPL below
- [Authentication and file integrity correlation](detections/authentication-file-integrity-correlation.md)

```spl
index=authwatch sourcetype="authwatch:file_integrity"
| spath input=_raw path=host output=authwatch_host
| spath input=_raw
| dedup event_id
| table _time authwatch_host event_id path change_type previous_sha256 current_sha256
| sort - _time
```

The file integrity observation type corresponds to rule FIM-001 in the local report. Use distinct sourcetypes and the same monitored-host identifiers when combining events. The file change timestamp represents when it was observed by the scanner. Use the local integrated demo as a verified fixture when checking equivalent search results in Splunk.
