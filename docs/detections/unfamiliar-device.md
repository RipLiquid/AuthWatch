# Unfamiliar reported device (AUTH-007)

Enable this rule with `--advanced`. A successful login from a previously unobserved reported device identifier becomes a finding after at least five earlier known-device successful logins on that reported host and account in the prior 30 days.

Missing labels, explicit `os:` fallback labels, and common operating-system or generic device-type labels are excluded from the device baseline and candidates. Device labels are compared case-insensitively. The evidence lists prior known identifiers, the baseline start and previous known success time. A reported device label can suggest a new access pattern associated with [valid-account abuse (MITRE ATT&CK T1078)](https://attack.mitre.org/techniques/T1078/); it cannot establish physical hardware identity. A legitimate device replacement or enrollment can produce the same signal.

The advanced synthetic profile shows a login from `demo-device-02` after seven known successful sign-ins associated with `demo-device-01` for the same account on `auth-advanced-01`.

```bash
authwatch detect --advanced --baseline-days 30 --baseline-min-successes 5
```

## Splunk lab search

Use the bounded advanced synthetic host and a UTC search range containing the full baseline. The filtering below excludes common OS and generic labels. For real sources, explicitly distinguish device identifiers from operating-system fields during ingestion.

```spl
index=authwatch sourcetype="authwatch:authentication" status="success"
| eval authwatch_host=if(isnull(authwatch_host) OR len(trim(authwatch_host))=0,"(missing host)",trim(authwatch_host)), device_key=lower(trim(device))
| where authwatch_host="auth-advanced-01" AND NOT in(device_key,"","unknown","-","n/a","none","unspecified","unavailable","other","windows","linux","macos","mac os","osx","os x","ios","android","chromeos","chrome os","ubuntu","debian","fedora","red hat","unix","freebsd","darwin","macosx","iphone","ipad","pc","desktop","tablet","mobile","browser","rhel","centos","arch","kali","suse","opensuse","alpine","aix","sunos")
| where NOT match(device_key,"^(os:|((windows|ios|android|macos)[0-9])|((windows|linux|macos|mac os|os x|ios|android|chrome os|chromeos|ubuntu|debian|fedora|red hat|unix|freebsd|darwin|iphone|ipad|rhel|centos|arch|kali|suse|opensuse|alpine|aix|sunos) ))") AND NOT in(lower(trim(username)),"","unknown","-","n/a")
| fillnull value="unknown" source_ip
| stats count AS observations values(source_ip) AS source_ips BY authwatch_host username device_key _time
| eval history_row=json_object("time",_time,"value",device_key,"count",observations)
| eventstats values(history_row) AS history BY authwatch_host username
| eval source_ip=mvindex(source_ips,0)
| rename _time AS login_time
| fields authwatch_host username device_key source_ip login_time history
| mvexpand history
| eval prior_time=tonumber(json_extract(history,"time")), prior_value=json_extract(history,"value"), prior_count=tonumber(json_extract(history,"count"))
| where prior_time>=login_time-2592000 AND prior_time<login_time
| stats sum(prior_count) AS prior_known_successes sum(eval(if(prior_value=device_key,prior_count,0))) AS prior_same_value_successes values(prior_value) AS prior_values max(prior_time) AS last_known_success BY authwatch_host username device_key source_ip login_time
| where prior_known_successes>=5 AND prior_same_value_successes=0
| eval baseline_start=login_time-2592000, detection_time=strftime(login_time,"%Y-%m-%d %H:%M:%S")
| table detection_time authwatch_host username source_ip device_key prior_known_successes prior_values last_known_success baseline_start
```

Replace both `2592000` constants with baseline days × 86400, and adjust the `5` minimum history threshold. The local SQL queries are tested automatically. The bounded example needs validation on a live Splunk instance.
