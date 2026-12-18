# Credential-Stuffing Detection

Flag failed attempts against five or more distinct usernames on one monitored host from one source IP in one hourly bucket (AUTH-002). The synthetic example has 30 failures across 10 accounts. See [Splunk setup](../splunk-setup.md) for the monitored-host field.

```spl
index=authwatch sourcetype="authwatch:authentication" status="failed"
| eval authwatch_host=if(isnull(authwatch_host) OR len(trim(authwatch_host))=0,"(missing host)",trim(authwatch_host))
| bin _time span=1h
| stats dc(username) AS targeted_accounts count AS failed_attempts BY _time authwatch_host source_ip
| where targeted_accounts >= 5
| eval detection_time=strftime(_time,"%Y-%m-%d %H:%M:%S")
| table detection_time authwatch_host source_ip targeted_accounts failed_attempts
| sort - targeted_accounts
```
