# Possible Account Compromise

Flag the earliest successful login preceded by at least five failures for the same monitored host, username and source IP in one hourly bucket (AUTH-003). In the synthetic example, the success follows the last of 30 failures by 13 seconds. See [Splunk setup](../splunk-setup.md) for the monitored-host field.

```spl
index=authwatch sourcetype="authwatch:authentication"
| eval event_time=_time, tie_order=if(status="success",0,1),
    authwatch_host=if(isnull(authwatch_host) OR len(trim(authwatch_host))=0,"(missing host)",trim(authwatch_host))
| bin _time span=1h
| sort 0 authwatch_host source_ip username _time event_time tie_order
| streamstats current=f count(eval(status="failed")) AS failed_attempts
    max(eval(if(status="failed", event_time, null()))) AS last_failure
    BY _time authwatch_host source_ip username
| where status="success" AND failed_attempts >= 5 AND event_time > last_failure
| sort 0 event_time
| dedup _time authwatch_host source_ip username
| eval detection_time=strftime(_time,"%Y-%m-%d %H:%M:%S"),
       last_failure=strftime(last_failure,"%Y-%m-%d %H:%M:%S"),
       first_success=strftime(event_time,"%Y-%m-%d %H:%M:%S")
| table detection_time authwatch_host source_ip username failed_attempts last_failure first_success
| sort - failed_attempts
```

The chronological search counts failures before each success. Sorting successful sign-ins first when timestamps tie ensures that simultaneous failures do not count as preceding that success.
