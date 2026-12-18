# Brute-Force Detection

Flag five or more failed sign-ins for the same monitored host, username and source IP in one hourly bucket (AUTH-001). In the synthetic example, admin has 30 failures from 198.51.100.41. See [Splunk setup](../splunk-setup.md) for the monitored-host field.

```spl
index=authwatch sourcetype="authwatch:authentication" status="failed"
| eval authwatch_host=if(isnull(authwatch_host) OR len(trim(authwatch_host))=0,"(missing host)",trim(authwatch_host))
| bin _time span=1h
| stats count AS failed_attempts BY _time authwatch_host source_ip username
| where failed_attempts >= 5
| eval detection_time=strftime(_time,"%Y-%m-%d %H:%M:%S")
| table detection_time authwatch_host source_ip username failed_attempts
| sort - failed_attempts
```
