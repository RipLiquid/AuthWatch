# Detection reliability and evaluation

AuthWatch evaluates authentication activity by event time. AUTH-001 and AUTH-002 examine rolling windows ending at failures. AUTH-003 examines strictly earlier failures ending at each success. The lower bound is inclusive and configurable for every rule. Overlapping evidence intervals for a shared entity are combined into episodes. Counts refer to the representative window, and the complete episode bounds give investigative context.

## Configuration and reproducibility

The default window is 30 minutes and the default threshold is five for all three authentication rules. An auth-only run on the canonical seed still reports 50,064 events, one brute-force episode (30 failures), one multi-account episode (30 failures, 10 accounts), and one possible compromise (30 failures followed by a success).

```bash
python src/generate_logs.py --seed 42 --normal-count 50000
python src/init_db.py
python src/run_detections.py --json
python src/run_detections.py --window-minutes 45 --multi-account-threshold 7 --compromise-window-minutes 15
```

An individual `--brute-force-window-minutes`, `--multi-account-window-minutes`, or `--compromise-window-minutes` overrides the shared window. `--brute-force-threshold`, `--multi-account-threshold`, and `--compromise-threshold` control each rule's minimum count. `--correlation-window-minutes` controls the separate post-login integrity observation window.

The JSON report records the effective `detection_config`. Each authentication finding includes `window_start`, `window_end`, `window_minutes`, `threshold`, `first_failure`, `last_failure`, `episode_start`, and `episode_end`. The finding timestamp is the representative window's final event. The `hour_bucket` field remains available for display compatibility. AUTH-003 also lists every qualifying login in `successful_logins` while its primary `successful_login` is the earliest.

## Evaluation

Run a seeded scenario-level comparison for the three core authentication rules:

```bash
python src/evaluation.py --seeds 42 43 44
python src/evaluation.py --seeds 42 43 44 --json --output data/evaluation.json
```

The evaluation calls the same SQLite queries as the normal detector. Fourteen isolated scenario types include attacks, ordinary activity, ambiguous behavior, cross-hour attacks, the exact window boundary, distinct episodes, and same-second events. The seeds vary the timestamps, counts, event order and benign background. Ground truth lives on the scenarios and is never part of authentication detection queries.

Each rule is scored as a binary prediction for each scenario. A scenario with several episodes contributes one prediction per rule. True positives occur when the predicted rule matches the scenario's expected rule. False positives are predictions against a scenario without that label, and false negatives are expected rules without a finding.

Default results for 42 scenarios across seeds 42, 43 and 44:

| Rule | True positive | False positive | False negative | Precision | Recall |
|---|---:|---:|---:|---:|---:|
| AUTH-001 | 15 | 3 | 6 | 83.3% | 71.4% |
| AUTH-002 | 6 | 3 | 0 | 66.7% | 100.0% |
| AUTH-003 | 3 | 3 | 0 | 50.0% | 100.0% |
| Micro average | 24 | 9 | 6 | 72.7% | 80.0% |

Precision is TP / (TP + FP). Recall is TP / (TP + FN). The JSON report also includes true negatives and per-scenario predictions so the results can be independently inspected. A metric with an empty denominator is reported as null.

The benign retry bursts and shared-source failures expose expected false positives. Distributed and slow attacks expose gaps in single-source threshold rules. Changing thresholds can shift both precision and recall; the same scenario labels are retained when tuning. These synthetic benchmark results characterize controlled examples. They do not estimate detection or false-positive rates in live production systems. Integrity and correlation are tested separately by the deterministic test suite.

## Advanced evaluation

The optional `--advanced` profile enables four additional authentication rules. Together with the three core rules, the advanced benchmark evaluates 25 synthetic scenario types using each of the three default seeds. The core benchmark remains unchanged.

```bash
authwatch evaluate --advanced --seeds 42 43 44 --output data/advanced_evaluation.json
authwatch detect --advanced --spray-account-threshold 5 --distributed-source-threshold 3 --baseline-days 30
```

`--spray-window-minutes`, `--spray-account-threshold` and `--spray-max-attempts-per-account` tune suspected password spraying. `--distributed-window-minutes`, `--distributed-failure-threshold` and `--distributed-source-threshold` tune distributed guessing. `--baseline-days` and `--baseline-min-successes` set the historical lookback and minimum eligible prior successful logins for country and device novelty. The shared `--window-minutes` also applies to the rolling spray and distributed windows unless their own values are supplied.

Measured default results for 75 scenarios across seeds 42, 43 and 44:

| Rule | True positive | False positive | False negative | True negative | Precision | Recall |
|---|---:|---:|---:|---:|---:|---:|
| AUTH-001 | 15 | 3 | 6 | 51 | 83.3% | 71.4% |
| AUTH-002 | 9 | 3 | 0 | 63 | 75.0% | 100.0% |
| AUTH-003 | 3 | 3 | 0 | 69 | 50.0% | 100.0% |
| AUTH-004 | 3 | 6 | 0 | 66 | 33.3% | 100.0% |
| AUTH-005 | 3 | 3 | 0 | 69 | 50.0% | 100.0% |
| AUTH-006 | 3 | 3 | 0 | 69 | 50.0% | 100.0% |
| AUTH-007 | 3 | 3 | 0 | 69 | 50.0% | 100.0% |
| Micro average | 39 | 24 | 6 | 456 | 61.9% | 86.7% |

The expanded evaluation includes benign behaviour that resembles spraying, distributed activity, travel and a legitimately changed device. The advanced micro-average uses additional scenarios and rules, so it measures the expanded task. These controlled results demonstrate where thresholds and historical baselines create investigation workload, including known false positives. The benchmark does not establish operational detection accuracy.

## Finding schema and technique associations

The report records the authentication and integrity event totals, effective detection configuration, correlation window and a `findings` array. Every finding contains `finding_id`, `rule_id`, `source`, `severity`, `timestamp`, `host`, `evidence`, and `mitre_attack`. Each entry in `mitre_attack` is an object with `technique_id`, `name`, and `relationship` set to `potential`. The file integrity observation rule has an empty association list because a changed file alone does not identify an adversarial technique.

| Rule | Potential MITRE ATT&CK association |
|---|---|
| AUTH-001 and AUTH-005 | [T1110.001 Password Guessing](https://attack.mitre.org/techniques/T1110/001/) |
| AUTH-002 | [T1110.003 Password Spraying](https://attack.mitre.org/techniques/T1110/003/), [T1110.004 Credential Stuffing](https://attack.mitre.org/techniques/T1110/004/) |
| AUTH-004 | [T1110.003 Password Spraying](https://attack.mitre.org/techniques/T1110/003/) |
| AUTH-003, AUTH-006, AUTH-007 and CORR-001 | [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/) |

Technique associations describe behaviour that merits investigation. Authentication outcomes and reported identity attributes provide indicators without revealing attempted passwords or establishing credential theft, physical device identity, travel, attacker intent or the cause of file changes. Country values reflect imported or synthetic telemetry. Device novelty uses eligible identifiers and excludes generic operating-system descriptions.

The documented SPL uses exact elapsed seconds and reproduces the local candidate/episode logic for the bounded synthetic dataset. A live Splunk instance was unavailable for automated parity testing. Run the documented searches over the same data and compare entity, representative window, count, and episode bounds before relying on the SPL. Failure expansion and Splunk search limits can affect larger datasets.
