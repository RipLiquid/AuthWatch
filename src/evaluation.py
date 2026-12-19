"""Evaluate rolling authentication rules against seeded, labeled scenarios."""

import argparse
import json
import random
import sqlite3
import tempfile
from contextlib import closing
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from pathlib import Path

if __package__:
    from .init_db import CREATE_TABLE
    from .run_detections import DetectionConfig, add_config_arguments, config_from_args, run_detections
else:
    from init_db import CREATE_TABLE
    from run_detections import DetectionConfig, add_config_arguments, config_from_args, run_detections


DEFAULT_SEEDS = (42, 43, 44)
RULE_IDS = ("AUTH-001", "AUTH-002", "AUTH-003")
LIMITATIONS = (
    "Scenario-level labels describe intended behavior, not event-level attack detection. "
    "Each rule is scored once per isolated scenario, regardless of its finding count.",
    "The scenarios are synthetic rather than observed production traffic; scores are not "
    "estimates of operational false-positive rates or real-world effectiveness.",
    "Benign retries and shared-source login failures intentionally resemble attacks. "
    "Distributed or low-rate attacks expose the limits of source-specific rolling counts.",
    "Only the three core authentication rules are evaluated; file integrity and correlation "
    "are covered by separate deterministic integration tests.",
)


@dataclass(frozen=True)
class Scenario:
    name: str
    description: str
    expected_rules: tuple
    hosts: tuple
    events: tuple


def attempt(offset, *, status="failed", user="admin", source_ip="198.51.100.20", host_suffix=""):
    return offset, status, user, source_ip, host_suffix


def attempts(offsets, **kwargs):
    return [attempt(offset, **kwargs) for offset in offsets]


def build_scenarios(seed):
    rng = random.Random(seed)
    origin = datetime(2026, 8, 1 + rng.randrange(15), 8 + rng.randrange(8))
    burst = [-180, -120, -60, 30, 90]
    jitter = rng.randrange(-15, 16)
    burst = [seconds + jitter for seconds in burst]
    cases = []

    def add(name, description, expected_rules, activity):
        host_prefix = f"eval-{seed}-{name}"
        rows = []
        hosts = set()
        shift = rng.randrange(-8, 9)
        for seconds, status, user, source_ip, suffix in activity:
            host = host_prefix + suffix
            hosts.add(host)
            timestamp = (origin + timedelta(seconds=seconds + shift)).isoformat(sep=" ")
            rows.append((timestamp, user, source_ip, "Canada", "login", status, "linux", name, host))

        # Include low-volume labeled benign logins from unrelated sources.
        for index in range(rng.randint(3, 9)):
            timestamp = (origin + timedelta(seconds=rng.randrange(-4000, 4000))).isoformat(sep=" ")
            rows.append((
                timestamp, f"background{index}", f"192.0.2.{100 + index}", "Canada",
                "login", rng.choice(("success", "success", "failed")), "linux", "normal", host_prefix,
            ))
            hosts.add(host_prefix)

        rng.shuffle(rows)
        cases.append(Scenario(name, description, tuple(expected_rules), tuple(sorted(hosts)), tuple(rows)))

    add("cross_hour_guessing", "Fast password guessing straddles an hour boundary.",
        ("AUTH-001",), attempts(burst + [120 + jitter]))
    add("cross_hour_spray", "One source attempts several accounts across an hour boundary.",
        ("AUTH-002",), [attempt(offset, user=f"account{i}") for i, offset in enumerate(burst + [150])])
    add("compromise_sequence", "Earlier benign success, failed attack attempts, later success and failure.",
        ("AUTH-001", "AUTH-003"),
        [attempt(-400, status="success")] + attempts(burst)
        + [attempt(180, status="success"), attempt(200)])
    add("inclusive_window_edge", "Five guessing attempts span exactly thirty minutes.",
        ("AUTH-001",), attempts([-1800, -1250, -900, -450, 0]))
    add("repeated_bursts", "Two separate repeated-guessing episodes from the same source.",
        ("AUTH-001",), attempts(burst) + attempts([3600 + offset for offset in burst]))
    add("simultaneous_success", "Repeated guessing with an unordered same-second success.",
        ("AUTH-001",), attempts([0, 0, 0, 0, 0]) + [attempt(0, status="success")])
    add("distributed_guessing", "Several sources target the same account without local bursts.",
        ("AUTH-001",), [attempt(i * 25, source_ip=f"203.0.113.{i + 10}") for i in range(8)])
    add("slow_guessing", "An attacker makes repeated attempts more than a rolling window apart.",
        ("AUTH-001",), attempts([i * 1900 for i in range(7)]))
    add("ordinary_retry", "A user mistypes credentials twice, then succeeds.",
        (), attempts([0, 15]) + [attempt(30, status="success")])
    add("benign_retry_burst", "A legitimate user repeatedly mistypes a password and then succeeds.",
        (), attempts([i * 15 for i in range(6)]) + [attempt(120, status="success")])
    add("shared_nat_failures", "Routine login failures for unrelated users behind a single gateway.",
        (), [attempt(i * 20, user=f"user{i}") for i in range(7)])
    add("separate_hosts", "Failures split across different hosts, each below the threshold.",
        (), attempts([0, 15, 30], host_suffix="-one") + attempts([0, 15, 30], host_suffix="-two"))
    add("sparse_account_failures", "Unrelated accounts fail too far apart to form a burst.",
        (), [attempt(i * 1900, user=f"user{i}") for i in range(6)])
    add("account_reuse_suspected", "An attempted reused-credential campaign hits many accounts.",
        ("AUTH-002",), [
            attempt(i * rng.randrange(12, 22), user=f"account{i}") for i in range(rng.randint(7, 11))
        ])
    return tuple(cases)


def evaluate(seeds=DEFAULT_SEEDS, *, config=None):
    config = config if config is not None else DetectionConfig()
    seeds = tuple(seeds)
    if not seeds or any(type(seed) is not int for seed in seeds) or len(set(seeds)) != len(seeds):
        raise ValueError("Provide at least one distinct integer seed.")

    cases = []
    for seed in seeds:
        scenarios = build_scenarios(seed)
        with tempfile.TemporaryDirectory() as temp_dir:
            database = Path(temp_dir) / "evaluation.db"
            with closing(sqlite3.connect(database)) as connection, connection:
                connection.execute(CREATE_TABLE)
                connection.executemany(
                    """
                    INSERT INTO security_events (
                        timestamp, username, source_ip, country, event_type,
                        status, device, attack_type, host
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    [row for scenario in scenarios for row in scenario.events],
                )

            findings = run_detections(database, config=config)["findings"]
            for scenario in scenarios:
                detected = [
                    finding for finding in findings
                    if finding["source"] == "authentication" and finding["host"] in scenario.hosts
                ]
                predicted = {finding["rule_id"] for finding in detected}
                expected = set(scenario.expected_rules)
                cases.append({
                    "seed": seed,
                    "scenario": scenario.name,
                    "description": scenario.description,
                    "event_count": len(scenario.events),
                    "expected_rules": sorted(expected),
                    "detected_rules": sorted(predicted),
                    "false_positive_rules": sorted(predicted - expected),
                    "false_negative_rules": sorted(expected - predicted),
                    "finding_count": len(detected),
                })

    metrics = {
        rule_id: score_rule(cases, rule_id)
        for rule_id in RULE_IDS
    }
    counts = {
        key: sum(result[key] for result in metrics.values())
        for key in ("true_positive", "false_positive", "false_negative", "true_negative")
    }

    return {
        "seeds": list(seeds),
        "detection_config": asdict(config),
        "total_scenarios": len(cases),
        "metrics": metrics,
        "micro_average": rates(counts),
        "scenarios": cases,
        "limitations": list(LIMITATIONS),
    }


def score_rule(cases, rule_id):
    counts = {"true_positive": 0, "false_positive": 0, "false_negative": 0, "true_negative": 0}
    for case in cases:
        expected = rule_id in case["expected_rules"]
        detected = rule_id in case["detected_rules"]
        if expected and detected:
            counts["true_positive"] += 1
        elif detected:
            counts["false_positive"] += 1
        elif expected:
            counts["false_negative"] += 1
        else:
            counts["true_negative"] += 1
    return rates(counts)


def rates(counts):
    tp, fp, fn = (counts[key] for key in ("true_positive", "false_positive", "false_negative"))
    return {
        **counts,
        "precision": tp / (tp + fp) if tp + fp else None,
        "recall": tp / (tp + fn) if tp + fn else None,
    }


def main(argv=None, *, cwd_defaults=False):
    parser = argparse.ArgumentParser(description="Evaluate core authentication detections against labeled seeded scenarios.")
    parser.add_argument("--seeds", nargs="+", type=int, default=DEFAULT_SEEDS)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--output", type=Path)
    add_config_arguments(parser)
    args = parser.parse_args(argv)

    try:
        result = evaluate(args.seeds, config=config_from_args(args))
        payload = json.dumps(result, indent=2)
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(payload + "\n", encoding="utf-8")
        if args.json:
            print(payload)
        else:
            print(f"Scenarios: {result['total_scenarios']} across {len(result['seeds'])} seeds")
            for rule_id, metric in result["metrics"].items():
                precision = f"{metric['precision']:.1%}" if metric["precision"] is not None else "undefined"
                recall = f"{metric['recall']:.1%}" if metric["recall"] is not None else "undefined"
                print(f"{rule_id}: precision {precision}, recall {recall}")
            for limitation in result["limitations"]:
                print(f"- {limitation}")
    except (OSError, ValueError, sqlite3.Error) as error:
        parser.exit(1, f"Error: {error}\n")


if __name__ == "__main__":
    main()
