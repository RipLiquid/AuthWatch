import argparse
import csv
import random
from datetime import datetime, timedelta
from pathlib import Path

OUTPUT = Path(__file__).resolve().parents[1] / "data" / "authentication_logs.csv"
DEMO_HOST = "auth-server-01"
ADVANCED_HOST = "auth-advanced-01"

USERS = [
    "admin", "daniyal", "jsmith", "achen", "mgarcia",
    "slee", "rpatel", "service_backup", "helpdesk", "finance01"
]

DEVICES = ["windows", "linux", "macos"]

# Documentation/private IP ranges so the project does not rely on real-world hosts.
NORMAL_IPS = [
    "10.0.0.12", "10.0.0.27", "10.0.1.18", "192.168.1.14",
    "192.168.1.33", "172.16.0.20", "172.16.1.44"
]

SUSPICIOUS_IPS = [
    "192.0.2.10", "192.0.2.25",
    "198.51.100.8", "198.51.100.41",
    "203.0.113.7", "203.0.113.80"
]

COUNTRIES = ["Canada", "United States", "United Kingdom", "Germany", "Japan"]

FIELDS = [
    "timestamp",
    "username",
    "source_ip",
    "country",
    "event_type",
    "status",
    "device",
    "attack_type",
    "host"
]


def random_timestamp(start, end, rng=random):
    total_seconds = int((end - start).total_seconds())
    return start + timedelta(seconds=rng.randint(0, total_seconds))


def normal_event(start, end, rng=random):
    return {
        "timestamp": random_timestamp(start, end, rng).isoformat(sep=" "),
        "username": rng.choice(USERS),
        "source_ip": rng.choice(NORMAL_IPS),
        "country": "Canada",
        "event_type": "login",
        "status": rng.choices(["success", "failed"], weights=[96, 4], k=1)[0],
        "device": rng.choice(DEVICES),
        "attack_type": "normal"
    }


def brute_force_events(start):
    events = []
    attacker_ip = "198.51.100.41"
    target = "admin"

    for i in range(30):
        events.append({
            "timestamp": (start + timedelta(seconds=i * 8)).isoformat(sep=" "),
            "username": target,
            "source_ip": attacker_ip,
            "country": "Germany",
            "event_type": "login",
            "status": "failed",
            "device": "linux",
            "attack_type": "brute_force"
        })

    # A success after many failures creates an interesting investigation case.
    events.append({
        "timestamp": (start + timedelta(seconds=245)).isoformat(sep=" "),
        "username": target,
        "source_ip": attacker_ip,
        "country": "Germany",
        "event_type": "login",
        "status": "success",
        "device": "linux",
        "attack_type": "brute_force"
    })
    return events


def credential_stuffing_events(start):
    events = []
    attacker_ip = "203.0.113.80"

    for i, user in enumerate(USERS):
        for attempt in range(3):
            events.append({
                "timestamp": (
                    start + timedelta(seconds=(i * 30) + attempt * 4)
                ).isoformat(sep=" "),
                "username": user,
                "source_ip": attacker_ip,
                "country": "United States",
                "event_type": "login",
                "status": "failed",
                "device": "windows",
                "attack_type": "credential_stuffing"
            })
    return events


def suspicious_login_events(start):
    events = []

    cases = [
        ("finance01", "192.0.2.25", "Japan", "windows"),
        ("helpdesk", "203.0.113.7", "United Kingdom", "linux"),
        ("service_backup", "192.0.2.10", "Germany", "linux"),
    ]

    for i, (user, ip, country, device) in enumerate(cases):
        events.append({
            "timestamp": (start + timedelta(minutes=i * 13)).isoformat(sep=" "),
            "username": user,
            "source_ip": ip,
            "country": country,
            "event_type": "login",
            "status": "success",
            "device": device,
            "attack_type": "suspicious_login"
        })

    return events


def advanced_scenario_events():
    """Add independent advanced-rule fixtures to the original synthetic profile."""
    events = []

    def add(timestamp, username, source_ip, status, label, *, country="Canada", device="linux"):
        events.append({
            "timestamp": timestamp.isoformat(sep=" "), "username": username,
            "source_ip": source_ip, "country": country, "event_type": "login",
            "status": status, "device": device, "attack_type": label, "host": ADVANCED_HOST,
        })

    spray_start = datetime(2026, 8, 13, 1, 58)
    for index in range(8):
        for attempt in range(1 + index % 2):
            add(spray_start + timedelta(seconds=index * 35 + attempt * 5), f"spray-user-{index}",
                "192.0.2.50", "failed", "password_spraying")

    distributed_start = datetime(2026, 8, 14, 5)
    for index in range(6):
        add(distributed_start + timedelta(seconds=index * 20), "distributed-target",
            f"198.51.100.{50 + index}", "failed", "distributed_guessing")

    for index in range(6):
        add(datetime(2026, 8, 2 + index, 9), "analyst-demo", "192.0.2.60",
            "success", "normal", device="demo-device-01")

    add(datetime(2026, 8, 18, 4), "analyst-demo", "192.0.2.61", "success", "unusual_country",
        country="Japan", device="demo-device-01")
    add(datetime(2026, 8, 19, 5), "analyst-demo", "192.0.2.62", "success", "unfamiliar_device",
        device="demo-device-02")
    # A repeat from the new country and identifier should no longer be first-seen.
    add(datetime(2026, 8, 19, 5, 10), "analyst-demo", "192.0.2.62", "success", "normal",
        country="Japan", device="demo-device-02")
    return events


def generate_logs(normal_count=50000, *, output=OUTPUT, seed=42, advanced=False):
    if type(normal_count) is not int or normal_count < 0:
        raise ValueError("normal_count must be a nonnegative integer.")
    rng = random.Random(seed)
    output = Path(output)
    start = datetime(2026, 8, 1, 0, 0, 0)
    end = datetime(2026, 8, 20, 23, 59, 59)

    events = [normal_event(start, end, rng) for _ in range(normal_count)]

    events += brute_force_events(datetime(2026, 8, 12, 2, 15, 0))
    events += credential_stuffing_events(datetime(2026, 8, 15, 3, 5, 0))
    events += suspicious_login_events(datetime(2026, 8, 18, 1, 30, 0))

    for event in events:
        event["host"] = DEMO_HOST

    if advanced:
        events += advanced_scenario_events()

    events.sort(key=lambda event: event["timestamp"])

    output.parent.mkdir(parents=True, exist_ok=True)

    with output.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(events)

    print(f"Created {len(events):,} authentication events.")
    print(f"Saved to: {output}")


def main(argv=None, *, cwd_defaults=False):
    parser = argparse.ArgumentParser(description="Generate synthetic authentication events.")
    parser.add_argument("--normal-count", type=int, default=50000)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--advanced", action="store_true", help="Add synthetic scenarios for advanced authentication rules.")
    parser.add_argument("--output", type=Path, default=Path.cwd() / "data/authentication_logs.csv" if cwd_defaults else OUTPUT)
    args = parser.parse_args(argv)
    try:
        generate_logs(args.normal_count, output=args.output, seed=args.seed, advanced=args.advanced)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Error: {error}\n")


if __name__ == "__main__":
    main()
