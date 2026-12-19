# Distributed password guessing (AUTH-005)

Enable this rule with `--advanced`. It finds a reported account and host targeted by at least five failed logins across at least three distinct known source IPs in a rolling 30-minute window. Overlapping evidence intervals are combined, preserving the window with the most distinct sources and then the greatest number of failures.

The pattern can be consistent with distributed [password guessing (MITRE ATT&CK T1110.001)](https://attack.mitre.org/techniques/T1110/001/). Dynamic IPs, relays and shared infrastructure can create similar activity. A host missing from input is grouped as unknown and cannot establish a physical host's identity. Unknown source addresses and accounts are excluded.

```bash
authwatch detect --advanced --distributed-window-minutes 30 --distributed-failure-threshold 5 --distributed-source-threshold 3
```

## Splunk lab search

The advanced profile includes six sources and six failed attempts against `distributed-target` on `auth-advanced-01`.

```spl
index=authwatch sourcetype="authwatch:authentication" status="failed"
| eval authwatch_host=if(isnull(authwatch_host) OR len(trim(authwatch_host))=0,"(missing host)",trim(authwatch_host))
| where NOT in(lower(trim(source_ip)),"","unknown","-","n/a") AND NOT in(lower(trim(username)),"","unknown","-","n/a")
| stats count AS attempts BY authwatch_host username source_ip _time
| eval failure=json_object("time",_time,"source",source_ip,"count",attempts)
| eventstats values(failure) AS failures BY authwatch_host username
| dedup authwatch_host username _time
| rename _time AS window_end
| fields authwatch_host username window_end failures
| mvexpand failures
| eval failure_time=tonumber(json_extract(failures,"time")), failure_source=json_extract(failures,"source"), attempts=tonumber(json_extract(failures,"count"))
| where failure_time>=window_end-1800 AND failure_time<=window_end
| stats sum(attempts) AS failed_attempts dc(failure_source) AS distinct_sources values(failure_source) AS source_ips min(failure_time) AS first_failure max(failure_time) AS last_failure BY authwatch_host username window_end
| where failed_attempts>=5 AND distinct_sources>=3
| sort 0 authwatch_host username window_end
| streamstats current=f window=1 global=f last(window_end) AS preceding_end BY authwatch_host username
| eval starts_episode=if(isnull(preceding_end) OR first_failure>preceding_end,1,0)
| streamstats sum(starts_episode) AS episode BY authwatch_host username
| eventstats min(first_failure) AS episode_start max(window_end) AS episode_end BY authwatch_host username episode
| sort 0 -distinct_sources -failed_attempts +window_end
| dedup authwatch_host username episode
| eval window_start=window_end-1800, detection_time=strftime(window_end,"%Y-%m-%d %H:%M:%S")
| table detection_time authwatch_host username distinct_sources failed_attempts source_ips window_start window_end episode_start episode_end
```

Adjust the `1800`, `5`, and `3` constants to match the CLI configuration and include the full UTC lookback. This bounded search needs a live Splunk validation run. Automated tests cover the SQLite implementation.
