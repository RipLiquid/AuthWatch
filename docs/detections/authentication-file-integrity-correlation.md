# Authentication and file integrity correlation (CORR-001)

A successful login following repeated failures can indicate a possible account compromise. File changes observed shortly afterward on the same host provide additional evidence worth investigating.

## Detection rule

1. Identify an AUTH-003 possible compromise using the earliest successful sign-in preceded by at least five failures for the same host, username, and source IP in the same hourly bucket.
2. Identify FIM-001 file integrity change events from a baseline scan.
3. Emit a CORR-001 high-severity finding for each change on the same known host observed strictly after the suspicious success, no more than 30 minutes later.

Host identifiers must match, and missing or `unknown` hosts are excluded. An older authentication dataset with no host remains usable for auth-only detections but cannot produce a correlation. Correlation uses neither the synthetic `attack_type` label nor the source IP as the identity of the monitored host.

## Reproduce the lab

```bash
python src/demo_integrated.py
```

The demo writes `authentication_logs.csv`, `integrity_events.jsonl`, `authwatch.db`, and `findings.json` to the isolated `data/integrity_demo/` directory. Use `--output-dir PATH` to select a different output directory.

| Observation | UTC time | Evidence |
|---|---|---|
| Possible account compromise | 2026-08-12 02:19:05 | `admin` sign-in from `198.51.100.41` on `auth-server-01` after 30 failures |
| Integrity scan | 2026-08-12 02:20:00 | Modified `auth-service.conf`, deleted `review.marker`, new `unexpected.txt` |
| Correlation | 2026-08-12 02:20:00 | Three changes on `auth-server-01`, observed 55 seconds after the suspicious success |

The `service.info` file remains unchanged and does not produce a change event.

Read the report in a terminal:

```bash
python src/run_detections.py --database data/integrity_demo/authwatch.db --json
```

The JSON object includes `total_authentication_events`, `total_integrity_events`, `correlation_window_minutes`, and an array named `findings`. Each finding includes `finding_id`, `rule_id`, `source`, `severity`, `timestamp`, `host`, and `evidence`. The correlation contains both the authentication and integrity evidence needed to examine the sequence of events.

## Splunk saved search example

Import both demo streams following the [Splunk setup guide](../splunk-setup.md). For this example, choose an absolute time range covering the full demo in UTC, including the post-login observation. Select CSV event hosts using `authwatch_host` and JSON hosts from their payload to ensure that the host refers to the monitored system.

```spl
index=authwatch sourcetype="authwatch:authentication"
| eval authwatch_host=trim(authwatch_host)
| where isnotnull(authwatch_host) AND len(authwatch_host)>0 AND lower(authwatch_host)!="unknown"
| eval event_time=_time, tie_order=if(status="success",0,1)
| bin _time span=1h
| sort 0 authwatch_host source_ip username _time event_time tie_order
| streamstats current=f count(eval(status="failed")) AS failed_attempts
    max(eval(if(status="failed",event_time,null()))) AS last_failure
    BY _time authwatch_host source_ip username
| where status="success" AND failed_attempts>=5 AND event_time>last_failure
| sort 0 event_time
| dedup _time authwatch_host source_ip username
| rename event_time AS successful_login
| fields authwatch_host source_ip username successful_login failed_attempts last_failure
| join type=inner max=0 authwatch_host [
    search index=authwatch sourcetype="authwatch:file_integrity"
    | spath input=_raw path=host output=authwatch_host
    | spath input=_raw
    | dedup event_id
    | eval change_time=_time
    | fields authwatch_host event_id change_time path change_type previous_sha256 current_sha256
]
| eval elapsed_seconds=change_time-successful_login
| where elapsed_seconds>0 AND elapsed_seconds<=1800
| eval rule_id="CORR-001", severity="high",
    successful_login=strftime(successful_login,"%Y-%m-%d %H:%M:%S"),
    change_time=strftime(change_time,"%Y-%m-%d %H:%M:%S")
| table rule_id severity authwatch_host username source_ip failed_attempts successful_login change_time elapsed_seconds path change_type previous_sha256 current_sha256
| sort - change_time
```

Save the search as a report or use it to populate a Dashboard Studio table. This example joins bounded demo data, and larger deployments should account for Splunk's search and join limits. The automated tests exercise the local SQLite/Python pipeline. Validate SPL in your own authorized Splunk test environment before operating the search against additional telemetry.

## Analyst workflow

1. Review the suspicious sign-in sequence and the file's old and new hashes.
2. Determine whether an authorized deployment or other expected change occurred in the same period.
3. Inspect endpoint, identity, and process telemetry before deciding whether to contain the account or host.

The correlation measures temporal proximity on a known host. A scan timestamp is an observation time and does not show which person or process changed the file, or whether the suspicious sign-in caused the change. Fixed hourly authentication buckets and sampling between scans impose additional limits.
