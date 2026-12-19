"""Run an isolated authentication and file-integrity investigation demo."""

import argparse
import json
from pathlib import Path
import tempfile

if __package__:
    from .generate_logs import generate_logs
    from .init_db import build_database
    from .integrity_checker import create_baseline, scan_integrity
    from .run_detections import DetectionConfig, print_report, run_detections
else:
    from generate_logs import generate_logs
    from init_db import build_database
    from integrity_checker import create_baseline, scan_integrity
    from run_detections import DetectionConfig, print_report, run_detections


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUTPUT = ROOT / "data" / "integrity_demo"


def run_demo(output_dir=DEFAULT_OUTPUT, *, advanced=False):
    output_dir = Path(output_dir).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    # Every run gets a new synthetic monitored directory and database. Existing
    # demo reports are replaced only after the new pipeline has completed.
    with tempfile.TemporaryDirectory(prefix="fixture-", dir=output_dir) as temporary:
        workspace = Path(temporary)
        monitored = workspace / "monitored"
        monitored.mkdir()

        configuration = monitored / "auth-service.conf"
        configuration.write_bytes(b"require_mfa=true\n")
        unchanged = monitored / "service.info"
        unchanged.write_bytes(b"Authentication service\n")
        obsolete = monitored / "review.marker"
        obsolete.write_bytes(b"Pending review\n")

        baseline = workspace / "baseline.json"
        create_baseline(
            monitored, baseline, "auth-server-01",
            observed_at="2026-08-12 02:00:00",
        )

        # Synthetic changes on the host after the seeded suspicious login.
        configuration.write_bytes(b"require_mfa=false\n")
        obsolete.unlink()
        (monitored / "unexpected.txt").write_bytes(b"Unexpected file\n")

        integrity_events = workspace / "integrity_events.jsonl"
        scan = scan_integrity(
            monitored, baseline, integrity_events,
            observed_at="2026-08-12 02:20:00",
        )

        auth_csv = workspace / "authentication_logs.csv"
        database = workspace / "authwatch.db"
        findings = workspace / "findings.json"
        generate_logs(output=auth_csv, advanced=advanced)
        build_database(auth_csv=auth_csv, database=database, integrity_events=integrity_events)
        report = run_detections(database, config=DetectionConfig(advanced=advanced))
        findings.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print_report(report)

        for artifact in (auth_csv, database, integrity_events, findings):
            artifact.replace(output_dir / artifact.name)

    print("\nSynthetic file integrity summary")
    for state, count in scan["summary"].items():
        print(f"{state.title()}: {count}")
    print(f"Demo artifacts saved to: {output_dir}")
    return output_dir / "findings.json"


def main(argv=None, *, cwd_defaults=False):
    parser = argparse.ArgumentParser(description=__doc__)
    default_output = Path.cwd() / "data" / "integrity_demo" if cwd_defaults else DEFAULT_OUTPUT
    parser.add_argument("--output-dir", type=Path, default=default_output)
    parser.add_argument("--advanced", action="store_true", help="Include advanced synthetic authentication scenarios")
    args = parser.parse_args(argv)
    run_demo(args.output_dir, advanced=args.advanced)


if __name__ == "__main__":
    main()
