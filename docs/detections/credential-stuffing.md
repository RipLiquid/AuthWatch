# Credential-Stuffing Detection

Flag failed attempts against five or more distinct usernames from one source IP in one hourly bucket. The synthetic example has 30 failures across 10 accounts.

```spl
index=authwatch status="failed"
| bin _time span=1h
| stats dc(username) AS targeted_accounts count AS failed_attempts BY _time source_ip
| where targeted_accounts >= 5
| eval detection_time=strftime(_time,"%Y-%m-%d %H:%M:%S")
| table detection_time source_ip targeted_accounts failed_attempts
| sort - targeted_accounts
```
