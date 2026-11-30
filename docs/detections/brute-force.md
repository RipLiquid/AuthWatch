# Brute-Force Detection

Flag five or more failed sign-ins for the same username and source IP in one hourly bucket. In the synthetic example, admin has 30 failures from 198.51.100.41.

```spl
index=authwatch status="failed"
| bin _time span=1h
| stats count AS failed_attempts BY _time source_ip username
| where failed_attempts >= 5
| eval detection_time=strftime(_time,"%Y-%m-%d %H:%M:%S")
| table detection_time source_ip username failed_attempts
| sort - failed_attempts
```
