# Brute-force detection (AUTH-001)

Find at least five failed sign-ins to the same monitored host and account from the same source IP within any rolling 30-minute window. The window ends at a failed event and includes failures exactly 30 minutes earlier. Overlapping evidence intervals form one episode. The result reports the window with the largest failure count, choosing the earliest window on a tie.

The canonical dataset yields one episode for `admin` on `auth-server-01`, with 30 failures from `198.51.100.41`. This pattern is an investigative signal for [password guessing (MITRE ATT&CK T1110.001)](https://attack.mitre.org/techniques/T1110/001/). Routine password retries can trigger the same rule.

## SQLite and CLI

The Python runner executes the parameterized AUTH-001 query in [the SQL catalog](../../sql/detection_queries.sql). To adjust only this rule:

```bash
python src/run_detections.py --brute-force-window-minutes 15 --brute-force-threshold 6 --json
```

## Splunk search

Use the monitored-input host field from the [Splunk setup](../splunk-setup.md). This bounded-lab search enumerates candidate failure timestamps explicitly, compares their elapsed seconds, and collapses overlapping evidence intervals. It keeps exact second-boundary semantics, including events sharing one timestamp.

```spl
index=authwatch sourcetype="authwatch:authentication" status="failed"
| eval authwatch_host=if(isnull(authwatch_host) OR len(trim(authwatch_host))=0,"(missing host)",trim(authwatch_host))
| stats count AS attempts BY authwatch_host source_ip username _time
| eval failure=json_object("time",_time,"count",attempts)
| eventstats values(failure) AS failures BY authwatch_host source_ip username
| rename _time AS window_end
| fields authwatch_host source_ip username window_end failures
| mvexpand failures
| eval failure_time=tonumber(json_extract(failures,"time")), attempts=tonumber(json_extract(failures,"count"))
| where failure_time>=window_end-1800 AND failure_time<=window_end
| stats sum(attempts) AS failed_attempts min(failure_time) AS first_failure max(failure_time) AS last_failure BY authwatch_host source_ip username window_end
| where failed_attempts>=5
| sort 0 authwatch_host source_ip username window_end
| streamstats current=f window=1 global=f last(window_end) AS preceding_end BY authwatch_host source_ip username
| eval starts_episode=if(isnull(preceding_end) OR first_failure>preceding_end,1,0)
| streamstats sum(starts_episode) AS episode BY authwatch_host source_ip username
| eventstats min(first_failure) AS episode_start max(window_end) AS episode_end BY authwatch_host source_ip username episode
| sort 0 -failed_attempts +window_end
| dedup authwatch_host source_ip username episode
| eval window_start=window_end-1800, detection_time=strftime(window_end,"%Y-%m-%d %H:%M:%S")
| table detection_time authwatch_host source_ip username failed_attempts first_failure last_failure window_start window_end episode_start episode_end
```

Replace both occurrences of `1800` and the `5` threshold to match CLI configuration. Select a UTC search period that includes the complete rolling lookback. The SPL is supplied for validation in a Splunk test environment. Automated tests exercise SQLite rather than a live Splunk instance, and the explicit failure expansion is designed for bounded demonstration data.
