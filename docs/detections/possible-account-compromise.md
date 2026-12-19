# Possible account compromise (AUTH-003)

Flag a successful sign-in preceded by at least five failures against the same account, monitored host and source IP in the previous rolling 30 minutes. Failures at the exact success timestamp are excluded because their order cannot be established. Earlier successes and failures after a qualifying success do not mask that finding.

Overlapping evidence intervals form one episode, represented by its earliest qualifying success. Each additional qualifying success is retained in the evidence for file integrity correlation. The canonical dataset contains one such episode, with a success 13 seconds after the last of 30 failures. The behavior is a possible indicator of [valid-account abuse (MITRE ATT&CK T1078)](https://attack.mitre.org/techniques/T1078/).

## SQLite and CLI

The Python runner uses AUTH-003 from [the SQL catalog](../../sql/detection_queries.sql).

```bash
python src/run_detections.py --compromise-window-minutes 20 --compromise-threshold 6 --json
```

## Splunk search

Use the monitored-input host field from [Splunk setup](../splunk-setup.md). This search aggregates timestamp/status pairs, checks exact prior failure ranges, and retains the success timestamps associated with each episode.

```spl
index=authwatch sourcetype="authwatch:authentication" (status="failed" OR status="success")
| eval authwatch_host=if(isnull(authwatch_host) OR len(trim(authwatch_host))=0,"(missing host)",trim(authwatch_host))
| stats count AS attempts BY authwatch_host source_ip username _time status
| eval failure=if(status="failed",json_object("time",_time,"count",attempts),null())
| eventstats values(failure) AS failures BY authwatch_host source_ip username
| where status="success" AND isnotnull(failures)
| rename _time AS window_end
| fields authwatch_host source_ip username window_end failures
| mvexpand failures
| eval failure_time=tonumber(json_extract(failures,"time")), attempts=tonumber(json_extract(failures,"count"))
| where failure_time>=window_end-1800 AND failure_time<window_end
| stats sum(attempts) AS failed_attempts min(failure_time) AS first_failure max(failure_time) AS last_failure BY authwatch_host source_ip username window_end
| where failed_attempts>=5
| sort 0 authwatch_host source_ip username window_end
| streamstats current=f window=1 global=f last(window_end) AS preceding_end BY authwatch_host source_ip username
| eval starts_episode=if(isnull(preceding_end) OR first_failure>preceding_end,1,0)
| streamstats sum(starts_episode) AS episode BY authwatch_host source_ip username
| eventstats min(first_failure) AS episode_start max(window_end) AS episode_end values(window_end) AS successful_logins BY authwatch_host source_ip username episode
| sort 0 +window_end
| dedup authwatch_host source_ip username episode
| eval window_start=window_end-1800, detection_time=strftime(window_end,"%Y-%m-%d %H:%M:%S")
| table detection_time authwatch_host source_ip username failed_attempts first_failure last_failure window_start window_end episode_start episode_end successful_logins
```

Adjust the two `1800` expressions and the `5` failure threshold together with the CLI parameters. Include the full UTC lookback. The SPL is designed for bounded lab data and requires validation on a live Splunk instance. The automated suite verifies the SQLite detector.
