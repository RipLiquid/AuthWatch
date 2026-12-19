# Unusual login country (AUTH-006)

Enable this rule with `--advanced`. On a successful login with a known reported country, search the preceding 30 days for at least five successful sign-ins with known countries from the same reported host and account. A country absent from that history produces a finding. Failures, unknown countries, and simultaneous events cannot establish prior history. Country values are compared after trimming and case-normalization.

The evidence includes the reported country, prior distinct observed values, known prior success count, last known previous success and baseline start. A newly observed country can be consistent with [valid-account abuse (MITRE ATT&CK T1078)](https://attack.mitre.org/techniques/T1078/), routine travel, or a change in network routing. Country strings are supplied by the input, and the detector does not independently geolocate the source IP.

The advanced synthetic profile shows a first Japan login following six known Canada logins for `analyst-demo` on `auth-advanced-01`. The next Japan login is included in the learned baseline and does not produce a second country novelty finding.

```bash
authwatch detect --advanced --baseline-days 30 --baseline-min-successes 5
```

## Splunk lab search

This example restricts the search to the small advanced synthetic host to demonstrate exact elapsed-time and prior-success semantics. Extend it only to a suitably bounded set of identities. Use a UTC search time range containing the entire baseline.

```spl
index=authwatch sourcetype="authwatch:authentication" status="success"
| eval authwatch_host=if(isnull(authwatch_host) OR len(trim(authwatch_host))=0,"(missing host)",trim(authwatch_host)), country_key=lower(trim(country))
| where authwatch_host="auth-advanced-01" AND NOT in(country_key,"","unknown","-","n/a","none","unspecified","unavailable") AND NOT in(lower(trim(username)),"","unknown","-","n/a")
| fillnull value="unknown" source_ip
| stats count AS observations values(source_ip) AS source_ips BY authwatch_host username country_key _time
| eval history_row=json_object("time",_time,"value",country_key,"count",observations)
| eventstats values(history_row) AS history BY authwatch_host username
| eval source_ip=mvindex(source_ips,0)
| rename _time AS login_time
| fields authwatch_host username country_key source_ip login_time history
| mvexpand history
| eval prior_time=tonumber(json_extract(history,"time")), prior_value=json_extract(history,"value"), prior_count=tonumber(json_extract(history,"count"))
| where prior_time>=login_time-2592000 AND prior_time<login_time
| stats sum(prior_count) AS prior_known_successes sum(eval(if(prior_value=country_key,prior_count,0))) AS prior_same_value_successes values(prior_value) AS prior_values max(prior_time) AS last_known_success BY authwatch_host username country_key source_ip login_time
| where prior_known_successes>=5 AND prior_same_value_successes=0
| eval baseline_start=login_time-2592000, detection_time=strftime(login_time,"%Y-%m-%d %H:%M:%S")
| table detection_time authwatch_host username source_ip country_key prior_known_successes prior_values last_known_success baseline_start
```

Replace both `2592000` constants with baseline days × 86400 and change the minimum history `5` to match the CLI. This search demonstrates exact comparisons over small fixtures. The local SQL detector is automated-tested, while SPL parity requires validation in a live instance.
