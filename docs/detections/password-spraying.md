# Suspected password spraying (AUTH-004)

Enable this rule with `--advanced`. It looks for failures from a single reported source IP and host against at least five distinct accounts, with at most two failures per account in the same rolling 30-minute window. A strong multi-account pattern with low attempts per user is consistent with [password spraying (MITRE ATT&CK T1110.003)](https://attack.mitre.org/techniques/T1110/003/). The detector observes login outcomes and account counts, so it cannot establish password reuse. Shared sources and credential-stuffing attempts can trigger similar findings.

Overlapping evidence intervals form one episode, retaining the qualifying window with the largest number of targeted accounts and failures. Missing source/account fields do not count. The broader AUTH-002 rule remains eligible for the same activity.

```bash
authwatch detect --advanced --spray-account-threshold 5 --spray-max-attempts-per-account 2 --spray-window-minutes 30
```

## Splunk lab search

Use the monitored host field from [Splunk setup](../splunk-setup.md). The advanced synthetic profile includes eight targeted accounts, 12 failed attempts, and at most two per account on `auth-advanced-01`.

```spl
index=authwatch sourcetype="authwatch:authentication" status="failed"
| eval authwatch_host=if(isnull(authwatch_host) OR len(trim(authwatch_host))=0,"(missing host)",trim(authwatch_host))
| where NOT in(lower(trim(source_ip)),"","unknown","-","n/a") AND NOT in(lower(trim(username)),"","unknown","-","n/a")
| stats count AS attempts BY authwatch_host source_ip username _time
| eval failure=json_object("time",_time,"username",username,"count",attempts)
| eventstats values(failure) AS failures BY authwatch_host source_ip
| dedup authwatch_host source_ip _time
| rename _time AS window_end
| fields authwatch_host source_ip window_end failures
| mvexpand failures
| eval failure_time=tonumber(json_extract(failures,"time")), failure_user=json_extract(failures,"username"), attempts=tonumber(json_extract(failures,"count"))
| where failure_time>=window_end-1800 AND failure_time<=window_end
| stats sum(attempts) AS account_attempts min(failure_time) AS first_failure max(failure_time) AS last_failure BY authwatch_host source_ip window_end failure_user
| stats dc(failure_user) AS targeted_accounts sum(account_attempts) AS failed_attempts max(account_attempts) AS observed_max_attempts_per_account min(first_failure) AS first_failure max(last_failure) AS last_failure BY authwatch_host source_ip window_end
| where targeted_accounts>=5 AND observed_max_attempts_per_account<=2
| sort 0 authwatch_host source_ip window_end
| streamstats current=f window=1 global=f last(window_end) AS preceding_end BY authwatch_host source_ip
| eval starts_episode=if(isnull(preceding_end) OR first_failure>preceding_end,1,0)
| streamstats sum(starts_episode) AS episode BY authwatch_host source_ip
| eventstats min(first_failure) AS episode_start max(window_end) AS episode_end BY authwatch_host source_ip episode
| sort 0 -targeted_accounts -failed_attempts +window_end
| dedup authwatch_host source_ip episode
| eval window_start=window_end-1800, detection_time=strftime(window_end,"%Y-%m-%d %H:%M:%S")
| table detection_time authwatch_host source_ip targeted_accounts failed_attempts observed_max_attempts_per_account window_start window_end episode_start episode_end
```

Adjust the `1800`, `5`, and `2` constants with the corresponding CLI settings. Include the complete UTC lookback. The SQLite detector is covered by automated tests. The SPL uses explicit failure expansion for bounded lab data and requires validation on a live Splunk instance.
