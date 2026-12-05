"""Run the monitor and local dashboard."""

import argparse
from pathlib import Path

from .monitor import Monitor
from .scoring import Rules
from .web import create_app


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--watch", required=True, type=Path, help="directory to monitor recursively")
    parser.add_argument("--database", type=Path, default=Path("events.sqlite"), help="SQLite history file")
    parser.add_argument("--rules", type=Path, help="JSON file with overrides for the default rules")
    parser.add_argument("--port", type=int, default=5050, help="local dashboard port (default: %(default)s)")
    parser.add_argument("--canary", action="append", default=[], type=Path,
                        help="register an existing decoy relative to --watch (repeatable)")
    args = parser.parse_args()
    try:
        rules = Rules.load(args.rules)
        with Monitor(args.watch, args.database, rules, canaries=args.canary) as monitor:
            create_app(monitor).run(host="127.0.0.1", port=args.port, use_reloader=False)
    except (OSError, TypeError, ValueError) as error:
        parser.exit(2, f"Could not start the detector. {error}\n")


if __name__ == "__main__":
    main()
