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

-- query: AUTH-004
-- Possible password spraying: many accounts, but few failures per account.
-- Bind window_minutes, account_threshold and max_attempts_per_account.
WITH anchors AS (
    SELECT DISTINCT host, source_ip, timestamp
    FROM security_events
    WHERE status = 'failed'
      AND lower(trim(source_ip)) NOT IN ('', 'unknown', '-', 'n/a')
      AND lower(trim(username)) NOT IN ('', 'unknown', '-', 'n/a')
),
account_counts AS (
    SELECT a.host, a.source_ip, a.timestamp AS window_end, f.username,
           MIN(f.timestamp) AS first_failure, MAX(f.timestamp) AS last_failure,
           COUNT(f.event_id) AS account_attempts
    FROM anchors AS a
    JOIN security_events AS f
      ON f.host IS a.host
     AND f.source_ip = a.source_ip
     AND f.status = 'failed'
     AND lower(trim(f.username)) NOT IN ('', 'unknown', '-', 'n/a')
     AND f.timestamp BETWEEN datetime(a.timestamp, '-' || :window_minutes || ' minutes')
                         AND a.timestamp
    GROUP BY a.host, a.source_ip, a.timestamp, f.username
),
qualifying AS (
    SELECT host, source_ip, window_end, COUNT(*) AS targeted_accounts,
           MIN(first_failure) AS first_failure, MAX(last_failure) AS last_failure,
           SUM(account_attempts) AS failed_attempts,
           MAX(account_attempts) AS observed_max_attempts_per_account
    FROM account_counts
    GROUP BY host, source_ip, window_end
    HAVING COUNT(*) >= :account_threshold
       AND MAX(account_attempts) <= :max_attempts_per_account
),
ordered AS (
    SELECT *, LAG(window_end) OVER (PARTITION BY host, source_ip ORDER BY window_end) AS preceding_end
    FROM qualifying
),
episodes AS (
    SELECT *, SUM(
        CASE WHEN preceding_end IS NULL OR first_failure > preceding_end THEN 1 ELSE 0 END
    ) OVER (PARTITION BY host, source_ip ORDER BY window_end ROWS UNBOUNDED PRECEDING) AS episode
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
SELECT host, source_ip, targeted_accounts, failed_attempts, observed_max_attempts_per_account,
       first_failure, last_failure,
       datetime(window_end, '-' || :window_minutes || ' minutes') AS window_start,
       window_end, episode_start, episode_end
FROM ranked
WHERE representative = 1
ORDER BY targeted_accounts DESC, failed_attempts DESC, window_end, host, source_ip;

-- query: AUTH-005
-- Distributed guessing: many failures and distinct source IPs against one account.
-- Bind window_minutes, failure_threshold and source_threshold.
WITH anchors AS (
    SELECT DISTINCT host, username, timestamp
    FROM security_events
    WHERE status = 'failed'
      AND lower(trim(source_ip)) NOT IN ('', 'unknown', '-', 'n/a')
      AND lower(trim(username)) NOT IN ('', 'unknown', '-', 'n/a')
),
qualifying AS (
    SELECT a.host, a.username, a.timestamp AS window_end,
           MIN(f.timestamp) AS first_failure, MAX(f.timestamp) AS last_failure,
           COUNT(f.event_id) AS failed_attempts,
           COUNT(DISTINCT f.source_ip) AS distinct_sources,
           json_group_array(DISTINCT f.source_ip) AS source_ips
    FROM anchors AS a
    JOIN security_events AS f
      ON f.host IS a.host
     AND f.username = a.username
     AND f.status = 'failed'
     AND lower(trim(f.source_ip)) NOT IN ('', 'unknown', '-', 'n/a')
     AND f.timestamp BETWEEN datetime(a.timestamp, '-' || :window_minutes || ' minutes')
                         AND a.timestamp
    GROUP BY a.host, a.username, a.timestamp
    HAVING COUNT(f.event_id) >= :failure_threshold
       AND COUNT(DISTINCT f.source_ip) >= :source_threshold
),
ordered AS (
    SELECT *, LAG(window_end) OVER (PARTITION BY host, username ORDER BY window_end) AS preceding_end
    FROM qualifying
),
episodes AS (
    SELECT *, SUM(
        CASE WHEN preceding_end IS NULL OR first_failure > preceding_end THEN 1 ELSE 0 END
    ) OVER (PARTITION BY host, username ORDER BY window_end ROWS UNBOUNDED PRECEDING) AS episode
    FROM ordered
),
ranked AS (
    SELECT *,
           MIN(first_failure) OVER (PARTITION BY host, username, episode) AS episode_start,
           MAX(window_end) OVER (PARTITION BY host, username, episode) AS episode_end,
           ROW_NUMBER() OVER (
               PARTITION BY host, username, episode
               ORDER BY distinct_sources DESC, failed_attempts DESC, window_end
           ) AS representative
    FROM episodes
)
SELECT host, username, failed_attempts, distinct_sources, source_ips, first_failure, last_failure,
       datetime(window_end, '-' || :window_minutes || ' minutes') AS window_start,
       window_end, episode_start, episode_end
FROM ranked
WHERE representative = 1
ORDER BY distinct_sources DESC, failed_attempts DESC, window_end, host, username;

-- query: AUTH-006
-- Prior-success baseline for an unusual reported login country.
-- Bind baseline_days and baseline_min_successes. Unknown values are excluded.
WITH normalized AS (
    SELECT event_id, host, username, source_ip, timestamp, country,
           lower(trim(country)) AS value,
           CAST(strftime('%s', timestamp) AS INTEGER) AS event_epoch
    FROM security_events
    WHERE status = 'success'
),
known AS (
    SELECT * FROM normalized
    WHERE event_epoch IS NOT NULL
      AND value NOT IN ('', 'unknown', '-', 'n/a', 'none', 'unspecified', 'unavailable')
      AND lower(trim(username)) NOT IN ('', 'unknown', '-', 'n/a')
),
history AS (
    SELECT *,
           COUNT(*) OVER (
               PARTITION BY host, username ORDER BY event_epoch
               RANGE BETWEEN (:baseline_days * 86400) PRECEDING AND 1 PRECEDING
           ) AS prior_known_successes,
           COUNT(*) OVER (
               PARTITION BY host, username, value ORDER BY event_epoch
               RANGE BETWEEN (:baseline_days * 86400) PRECEDING AND 1 PRECEDING
           ) AS prior_same_value_successes,
           MAX(timestamp) OVER (
               PARTITION BY host, username ORDER BY event_epoch
               RANGE BETWEEN (:baseline_days * 86400) PRECEDING AND 1 PRECEDING
           ) AS last_known_success
    FROM known
),
candidates AS (
    SELECT host, username, MIN(source_ip) AS source_ip, timestamp,
           MIN(country) AS country, value, event_epoch, prior_known_successes, last_known_success
    FROM history
    WHERE prior_known_successes >= :baseline_min_successes
      AND prior_same_value_successes = 0
    GROUP BY host, username, timestamp, value, event_epoch, prior_known_successes, last_known_success
)
SELECT c.host, c.username, c.source_ip, c.timestamp, c.country,
       c.prior_known_successes, c.last_known_success,
       datetime(c.timestamp, '-' || :baseline_days || ' days') AS baseline_start,
       (
           SELECT json_group_array(p.value) FROM (
               SELECT DISTINCT value FROM known
               WHERE host IS c.host AND username = c.username
                 AND event_epoch >= c.event_epoch - (:baseline_days * 86400)
                 AND event_epoch < c.event_epoch
               ORDER BY value
           ) AS p
       ) AS prior_values
FROM candidates AS c
ORDER BY c.timestamp, c.host, c.username, c.value;

-- query: AUTH-007
-- Prior-success baseline for unfamiliar reported device identifiers.
-- Common OS labels and placeholders are not treated as device identifiers.
WITH normalized AS (
    SELECT event_id, host, username, source_ip, timestamp, device,
           lower(trim(device)) AS value,
           CAST(strftime('%s', timestamp) AS INTEGER) AS event_epoch
    FROM security_events
    WHERE status = 'success'
),
known AS (
    SELECT * FROM normalized
    WHERE event_epoch IS NOT NULL
      AND value NOT IN (
          '', 'unknown', '-', 'n/a', 'none', 'unspecified', 'unavailable', 'other',
          'windows', 'linux', 'macos', 'mac os', 'osx', 'os x', 'ios', 'android',
          'chromeos', 'chrome os', 'ubuntu', 'debian', 'fedora', 'red hat', 'unix',
          'freebsd', 'darwin', 'macosx', 'iphone', 'ipad', 'pc', 'desktop', 'tablet', 'mobile', 'browser',
          'rhel', 'centos', 'arch', 'kali', 'suse', 'opensuse', 'alpine', 'aix', 'sunos'
      )
      AND value NOT LIKE 'os:%'
      AND value NOT LIKE 'windows %' AND value NOT GLOB 'windows[0-9]*'
      AND value NOT LIKE 'linux %' AND value NOT LIKE 'macos %'
      AND value NOT LIKE 'mac os %' AND value NOT LIKE 'os x %'
      AND value NOT LIKE 'ios %' AND value NOT LIKE 'android %'
      AND value NOT GLOB 'ios[0-9]*' AND value NOT GLOB 'android[0-9]*' AND value NOT GLOB 'macos[0-9]*'
      AND value NOT LIKE 'chrome os %' AND value NOT LIKE 'chromeos %'
      AND value NOT LIKE 'ubuntu %' AND value NOT LIKE 'debian %'
      AND value NOT LIKE 'fedora %' AND value NOT LIKE 'red hat %'
      AND value NOT LIKE 'unix %' AND value NOT LIKE 'freebsd %'
      AND value NOT LIKE 'darwin %' AND value NOT LIKE 'iphone %' AND value NOT LIKE 'ipad %'
      AND value NOT LIKE 'rhel %' AND value NOT LIKE 'centos %' AND value NOT LIKE 'arch %'
      AND value NOT LIKE 'kali %' AND value NOT LIKE 'suse %' AND value NOT LIKE 'opensuse %'
      AND value NOT LIKE 'alpine %' AND value NOT LIKE 'aix %' AND value NOT LIKE 'sunos %'
      AND lower(trim(username)) NOT IN ('', 'unknown', '-', 'n/a')
),
history AS (
    SELECT *,
           COUNT(*) OVER (
               PARTITION BY host, username ORDER BY event_epoch
               RANGE BETWEEN (:baseline_days * 86400) PRECEDING AND 1 PRECEDING
           ) AS prior_known_successes,
           COUNT(*) OVER (
               PARTITION BY host, username, value ORDER BY event_epoch
               RANGE BETWEEN (:baseline_days * 86400) PRECEDING AND 1 PRECEDING
           ) AS prior_same_value_successes,
           MAX(timestamp) OVER (
               PARTITION BY host, username ORDER BY event_epoch
               RANGE BETWEEN (:baseline_days * 86400) PRECEDING AND 1 PRECEDING
           ) AS last_known_success
    FROM known
),
candidates AS (
    SELECT host, username, MIN(source_ip) AS source_ip, timestamp,
           MIN(device) AS device, value, event_epoch, prior_known_successes, last_known_success
    FROM history
    WHERE prior_known_successes >= :baseline_min_successes
      AND prior_same_value_successes = 0
    GROUP BY host, username, timestamp, value, event_epoch, prior_known_successes, last_known_success
)
SELECT c.host, c.username, c.source_ip, c.timestamp, c.device,
       c.prior_known_successes, c.last_known_success,
       datetime(c.timestamp, '-' || :baseline_days || ' days') AS baseline_start,
       (
           SELECT json_group_array(p.value) FROM (
               SELECT DISTINCT value FROM known
               WHERE host IS c.host AND username = c.username
                 AND event_epoch >= c.event_epoch - (:baseline_days * 86400)
                 AND event_epoch < c.event_epoch
               ORDER BY value
           ) AS p
       ) AS prior_values
FROM candidates AS c
ORDER BY c.timestamp, c.host, c.username, c.value;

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
