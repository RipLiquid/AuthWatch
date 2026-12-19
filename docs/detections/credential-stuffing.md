# Multi-account failures (AUTH-002)

Find failed sign-ins to at least five distinct accounts on the same monitored host from one source IP within a rolling 30-minute window. Overlapping evidence intervals form a single episode. The result retains the window with the highest distinct-account count, then highest failure count and earliest timestamp.

The canonical dataset yields one episode with 30 failures across ten accounts. Multi-account failures may be consistent with [password spraying (MITRE ATT&CK T1110.003)](https://attack.mitre.org/techniques/T1110/003/) or [credential stuffing (T1110.004)](https://attack.mitre.org/techniques/T1110/004/). The observed events do not identify which credentials an attacker used. Shared IPs can also cause legitimate multi-account activity.

## SQLite and CLI

The Python runner uses the named AUTH-002 query from [the SQL catalog](../../sql/detection_queries.sql).

```bash
python src/run_detections.py --multi-account-window-minutes 20 --multi-account-threshold 7 --json
```

## Splunk search

This bounded search uses exact elapsed seconds and aggregates repeated events at a timestamp before comparing candidates. The monitored-input host field is described in [Splunk setup](../splunk-setup.md).

```spl
index=authwatch sourcetype="authwatch:authentication" status="failed"
| eval authwatch_host=if(isnull(authwatch_host) OR len(trim(authwatch_host))=0,"(missing host)",trim(authwatch_host))
| stats count AS attempts BY authwatch_host source_ip username _time
| eval failure=json_object("time",_time,"username",username,"count",attempts)
| eventstats values(failure) AS failures BY authwatch_host source_ip
| dedup authwatch_host source_ip _time
| rename _time AS window_end
| fields authwatch_host source_ip window_end failures
| mvexpand failures
| eval failure_time=tonumber(json_extract(failures,"time")), failure_user=json_extract(failures,"username"), attempts=tonumber(json_extract(failures,"count"))
| where failure_time>=window_end-1800 AND failure_time<=window_end
| stats dc(failure_user) AS targeted_accounts sum(attempts) AS failed_attempts min(failure_time) AS first_failure max(failure_time) AS last_failure BY authwatch_host source_ip window_end
| where targeted_accounts>=5
| sort 0 authwatch_host source_ip window_end
| streamstats current=f window=1 global=f last(window_end) AS preceding_end BY authwatch_host source_ip
| eval starts_episode=if(isnull(preceding_end) OR first_failure>preceding_end,1,0)
| streamstats sum(starts_episode) AS episode BY authwatch_host source_ip
| eventstats min(first_failure) AS episode_start max(window_end) AS episode_end BY authwatch_host source_ip episode
| sort 0 -targeted_accounts -failed_attempts +window_end
| dedup authwatch_host source_ip episode
| eval window_start=window_end-1800, detection_time=strftime(window_end,"%Y-%m-%d %H:%M:%S")
| table detection_time authwatch_host source_ip targeted_accounts failed_attempts first_failure last_failure window_start window_end episode_start episode_end
```

Replace both `1800` expressions and the `5` distinct-user threshold to match the CLI. Include the full lookback in the UTC search period. The SPL is designed for synthetic lab data and requires a live Splunk validation run. SQLite-based tests verify the local implementation.
