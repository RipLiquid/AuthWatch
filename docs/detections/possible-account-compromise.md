# Possible Account Compromise

Flag a successful login after at least five failures by the same username and source IP in one hourly bucket. In the synthetic example, the success follows the last of 30 failures by 13 seconds.

```spl
index=authwatch
| eval event_time=_time
| bin _time span=1h
| stats
    count(eval(status="failed")) AS failed_attempts
    max(eval(if(status="failed", event_time, null()))) AS last_failure
    min(eval(if(status="success", event_time, null()))) AS first_success
    BY _time source_ip username
| where failed_attempts >= 5
    AND isnotnull(first_success)
    AND first_success > last_failure
| eval detection_time=strftime(_time,"%Y-%m-%d %H:%M:%S"),
       last_failure=strftime(last_failure,"%Y-%m-%d %H:%M:%S"),
       first_success=strftime(first_success,"%Y-%m-%d %H:%M:%S")
| table detection_time source_ip username failed_attempts last_failure first_success
| sort - failed_attempts
```
