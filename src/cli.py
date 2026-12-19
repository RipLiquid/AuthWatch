"""The installed AuthWatch command-line interface."""

import argparse
import sys
from importlib.metadata import version

from . import demo_integrated, evaluation, generate_logs, init_db, integrity_checker, log_import, monitor, run_detections


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = argparse.ArgumentParser(
        prog="authwatch",
        description="Authentication detection and file integrity monitoring lab.",
        epilog="Run authwatch COMMAND --help for command-specific options.",
    )
    parser.add_argument("--version", action="version", version=f"authwatch {version('authwatch')}")
    commands = {
        "generate": (generate_logs, "Generate synthetic authentication events"),
        "ingest": (init_db, "Load authentication and/or integrity events into SQLite"),
        "detect": (run_detections, "Run detections and export findings"),
        "integrity": (integrity_checker, "Create a file baseline or scan for changes"),
        "demo": (demo_integrated, "Run the integrated synthetic investigation"),
        "evaluate": (evaluation, "Evaluate detections against synthetic ground truth"),
        "import-logs": (log_import, "Normalize authentication log exports"),
        "monitor": (monitor, "Poll a file integrity baseline for new differences"),
    }
    subparsers = parser.add_subparsers(dest="command", required=True)
    for name, (_, description) in commands.items():
        subparsers.add_parser(name, add_help=False, help=description)

    arguments = parser.parse_args(argv[:1])
    module = commands[arguments.command][0]
    if arguments.command in ("integrity", "import-logs", "monitor"):
        return module.main(argv[1:])
    return module.main(argv[1:], cwd_defaults=True)
