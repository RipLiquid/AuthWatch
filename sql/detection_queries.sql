-- AUTHWATCH DETECTION QUERIES
-- Important: detections do not use the synthetic attack_type ground-truth label.
-- The runner reads each named query below so its results match this catalog.

-- query: total_events
SELECT COUNT(*) AS total_events
FROM security_events;

-- query: failed_by_ip
SELECT source_ip, COUNT(*) AS failed_attempts
FROM security_events
WHERE status = 'failed'
GROUP BY source_ip
ORDER BY failed_attempts DESC;

-- query: AUTH-001
-- Five or more failed attempts in one clock-hour bucket.
SELECT
    strftime('%Y-%m-%d %H:00:00', timestamp) AS hour_bucket,
    host,
    source_ip,
    username,
    COUNT(*) AS failed_attempts
FROM security_events
WHERE status = 'failed'
GROUP BY hour_bucket, host, source_ip, username
HAVING COUNT(*) >= 5
ORDER BY failed_attempts DESC, hour_bucket, host, source_ip, username;

-- query: AUTH-002
-- Five or more distinct target accounts in one clock-hour bucket.
SELECT
    strftime('%Y-%m-%d %H:00:00', timestamp) AS hour_bucket,
    host,
    source_ip,
    COUNT(DISTINCT username) AS targeted_accounts,
    COUNT(*) AS failed_attempts
FROM security_events
WHERE status = 'failed'
GROUP BY hour_bucket, host, source_ip
HAVING COUNT(DISTINCT username) >= 5
ORDER BY targeted_accounts DESC, failed_attempts DESC, hour_bucket, host, source_ip;

-- query: AUTH-003
-- Select the first successful login with at least five strictly earlier failures
-- from the same host, source IP, and username within that clock-hour bucket.
WITH qualifying_successes AS (
    SELECT
        strftime('%Y-%m-%d %H:00:00', s.timestamp) AS hour_bucket,
        s.host,
        s.source_ip,
        s.username,
        COUNT(f.event_id) AS failed_attempts,
        MAX(f.timestamp) AS last_failure,
        s.timestamp AS successful_login,
        s.event_id
    FROM security_events AS s
    JOIN security_events AS f
      ON f.source_ip = s.source_ip
     AND f.username = s.username
     AND f.host IS s.host
     AND f.status = 'failed'
     AND f.timestamp >= strftime('%Y-%m-%d %H:00:00', s.timestamp)
     AND f.timestamp < s.timestamp
    WHERE s.status = 'success'
    GROUP BY s.event_id
    HAVING COUNT(f.event_id) >= 5
),
ranked AS (
    SELECT *,
        ROW_NUMBER() OVER (
            PARTITION BY hour_bucket, host, source_ip, username
            ORDER BY successful_login, event_id
        ) AS sequence_rank
    FROM qualifying_successes
)
SELECT hour_bucket, host, source_ip, username, failed_attempts,
       last_failure, successful_login
FROM ranked
WHERE sequence_rank = 1
ORDER BY failed_attempts DESC, hour_bucket, host, source_ip, username;

-- query: FIM-001
-- Each imported change is evidence of a change from the trusted baseline.
SELECT event_id, timestamp, host, path, change_type,
       previous_sha256, current_sha256
FROM file_integrity_events
ORDER BY timestamp, event_id;

-- query: CORR-001
-- Run once per AUTH-003 finding, binding its known host, successful_login
-- timestamp and the window_minutes (30 by default). Chronological proximity
-- is evidence worth investigating; it does not establish causation.
SELECT event_id, timestamp, host, path, change_type,
       previous_sha256, current_sha256,
       CAST(strftime('%s', timestamp) AS INTEGER)
           - CAST(strftime('%s', :successful_login) AS INTEGER) AS elapsed_seconds
FROM file_integrity_events
WHERE :host IS NOT NULL
  AND trim(:host) <> ''
  AND lower(:host) <> 'unknown'
  AND host = :host
  AND timestamp > :successful_login
  AND timestamp <= datetime(:successful_login, '+' || :window_minutes || ' minutes')
ORDER BY timestamp, event_id;

-- query: foreign_successes
-- Supplemental review query, not an alert in the default runner.
SELECT timestamp, username, source_ip, country, device, host
FROM security_events
WHERE status = 'success'
  AND country <> 'Canada'
ORDER BY timestamp;

-- query: ground_truth
-- Ground-truth validation only.
SELECT attack_type, COUNT(*) AS event_count
FROM security_events
GROUP BY attack_type
ORDER BY event_count DESC;
