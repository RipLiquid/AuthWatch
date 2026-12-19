-- AUTHWATCH DETECTION QUERIES
-- The runner reads these named queries. Detection inputs never use attack_type.
-- For AUTH-001/002/003, bind :window_minutes and :threshold. A qualifying
-- rolling window ends at a relevant event and includes its lower time boundary.
-- Episodes merge overlapping evidence intervals for the same detection entity.
-- Findings retain the strongest single window (AUTH-001/002) or earliest
-- qualifying successful login (AUTH-003) for interpretable counts.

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
-- Repeated failures from the same host, source IP, and account.
WITH anchors AS (
    SELECT DISTINCT host, source_ip, username, timestamp
    FROM security_events
    WHERE status = 'failed'
),
qualifying AS (
    SELECT a.host, a.source_ip, a.username,
           datetime(a.timestamp, '-' || :window_minutes || ' minutes') AS window_start,
           a.timestamp AS window_end,
           MIN(f.timestamp) AS first_failure,
           MAX(f.timestamp) AS last_failure,
           COUNT(f.event_id) AS failed_attempts
    FROM anchors AS a
    JOIN security_events AS f
      ON f.host IS a.host
     AND f.source_ip = a.source_ip
     AND f.username = a.username
     AND f.status = 'failed'
     AND f.timestamp BETWEEN datetime(a.timestamp, '-' || :window_minutes || ' minutes')
                         AND a.timestamp
    GROUP BY a.host, a.source_ip, a.username, a.timestamp
    HAVING COUNT(f.event_id) >= :threshold
),
ordered AS (
    SELECT *, LAG(window_end) OVER (
        PARTITION BY host, source_ip, username ORDER BY window_end
    ) AS preceding_end
    FROM qualifying
),
episodes AS (
    SELECT *, SUM(
        CASE WHEN preceding_end IS NULL OR first_failure > preceding_end THEN 1 ELSE 0 END
    ) OVER (
        PARTITION BY host, source_ip, username ORDER BY window_end ROWS UNBOUNDED PRECEDING
    ) AS episode
    FROM ordered
),
ranked AS (
    SELECT *,
           MIN(first_failure) OVER (
               PARTITION BY host, source_ip, username, episode
           ) AS episode_start,
           MAX(window_end) OVER (
               PARTITION BY host, source_ip, username, episode
           ) AS episode_end,
           ROW_NUMBER() OVER (
               PARTITION BY host, source_ip, username, episode
               ORDER BY failed_attempts DESC, window_end
           ) AS representative
    FROM episodes
)
SELECT strftime('%Y-%m-%d %H:00:00', window_end) AS hour_bucket,
       host, source_ip, username, failed_attempts,
       first_failure, last_failure, window_start, window_end,
       episode_start, episode_end, :window_minutes AS window_minutes
FROM ranked
WHERE representative = 1
ORDER BY failed_attempts DESC, window_end, host, source_ip, username;

-- query: AUTH-002
-- One source IP and host with failures across multiple distinct accounts.
WITH anchors AS (
    SELECT DISTINCT host, source_ip, timestamp
    FROM security_events
    WHERE status = 'failed'
),
qualifying AS (
    SELECT a.host, a.source_ip,
           datetime(a.timestamp, '-' || :window_minutes || ' minutes') AS window_start,
           a.timestamp AS window_end,
           MIN(f.timestamp) AS first_failure,
           MAX(f.timestamp) AS last_failure,
           COUNT(DISTINCT f.username) AS targeted_accounts,
           COUNT(f.event_id) AS failed_attempts
    FROM anchors AS a
    JOIN security_events AS f
      ON f.host IS a.host
     AND f.source_ip = a.source_ip
     AND f.status = 'failed'
     AND f.timestamp BETWEEN datetime(a.timestamp, '-' || :window_minutes || ' minutes')
                         AND a.timestamp
    GROUP BY a.host, a.source_ip, a.timestamp
    HAVING COUNT(DISTINCT f.username) >= :threshold
),
ordered AS (
    SELECT *, LAG(window_end) OVER (
        PARTITION BY host, source_ip ORDER BY window_end
    ) AS preceding_end
    FROM qualifying
),
episodes AS (
    SELECT *, SUM(
        CASE WHEN preceding_end IS NULL OR first_failure > preceding_end THEN 1 ELSE 0 END
    ) OVER (
        PARTITION BY host, source_ip ORDER BY window_end ROWS UNBOUNDED PRECEDING
    ) AS episode
    FROM ordered
),
ranked AS (
    SELECT *,
           MIN(first_failure) OVER (PARTITION BY host, source_ip, episode) AS episode_start,
           MAX(window_end) OVER (PARTITION BY host, source_ip, episode) AS episode_end,
           ROW_NUMBER() OVER (
               PARTITION BY host, source_ip, episode
               ORDER BY targeted_accounts DESC, failed_attempts DESC, window_end
           ) AS representative
    FROM episodes
)
SELECT strftime('%Y-%m-%d %H:00:00', window_end) AS hour_bucket,
       host, source_ip, targeted_accounts, failed_attempts,
       first_failure, last_failure, window_start, window_end,
       episode_start, episode_end, :window_minutes AS window_minutes
FROM ranked
WHERE representative = 1
ORDER BY targeted_accounts DESC, failed_attempts DESC, window_end, host, source_ip;

-- query: AUTH-003
-- A successful login preceded by the threshold of strictly earlier failures
-- for the same host, source IP and account, within its rolling window.
-- Preserve all qualifying success times for downstream file integrity correlation.
WITH anchors AS (
    SELECT DISTINCT host, source_ip, username, timestamp
    FROM security_events
    WHERE status = 'success'
),
qualifying AS (
    SELECT a.host, a.source_ip, a.username,
           datetime(a.timestamp, '-' || :window_minutes || ' minutes') AS window_start,
           a.timestamp AS window_end,
           MIN(f.timestamp) AS first_failure,
           MAX(f.timestamp) AS last_failure,
           COUNT(f.event_id) AS failed_attempts,
           a.timestamp AS successful_login
    FROM anchors AS a
    JOIN security_events AS f
      ON f.host IS a.host
     AND f.source_ip = a.source_ip
     AND f.username = a.username
     AND f.status = 'failed'
     AND f.timestamp >= datetime(a.timestamp, '-' || :window_minutes || ' minutes')
     AND f.timestamp < a.timestamp
    GROUP BY a.host, a.source_ip, a.username, a.timestamp
    HAVING COUNT(f.event_id) >= :threshold
),
ordered AS (
    SELECT *, LAG(window_end) OVER (
        PARTITION BY host, source_ip, username ORDER BY window_end
    ) AS preceding_end
    FROM qualifying
),
episodes AS (
    SELECT *, SUM(
        CASE WHEN preceding_end IS NULL OR first_failure > preceding_end THEN 1 ELSE 0 END
    ) OVER (
        PARTITION BY host, source_ip, username ORDER BY window_end ROWS UNBOUNDED PRECEDING
    ) AS episode
    FROM ordered
),
ranked AS (
    SELECT *,
           MIN(first_failure) OVER (
               PARTITION BY host, source_ip, username, episode
           ) AS episode_start,
           MAX(window_end) OVER (
               PARTITION BY host, source_ip, username, episode
           ) AS episode_end,
           GROUP_CONCAT(successful_login) OVER (
               PARTITION BY host, source_ip, username, episode
               ORDER BY successful_login
               ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING
           ) AS successful_logins,
           ROW_NUMBER() OVER (
               PARTITION BY host, source_ip, username, episode
               ORDER BY successful_login
           ) AS representative
    FROM episodes
)
SELECT strftime('%Y-%m-%d %H:00:00', window_end) AS hour_bucket,
       host, source_ip, username, failed_attempts, successful_login, successful_logins,
       first_failure, last_failure, window_start, window_end,
       episode_start, episode_end, :window_minutes AS window_minutes
FROM ranked
WHERE representative = 1
ORDER BY failed_attempts DESC, window_end, host, source_ip, username;

-- query: FIM-001
-- Each imported change is evidence of a change from the trusted baseline.
SELECT event_id, timestamp, host, path, change_type,
       previous_sha256, current_sha256
FROM file_integrity_events
ORDER BY timestamp, event_id;

-- query: CORR-001
-- Run once per qualifying AUTH-003 success, binding its known host,
-- successful_login and window_minutes (30 by default). The runner deduplicates
-- each file/change per auth episode and retains the closest earlier login.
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
