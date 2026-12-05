"""Measure normal folder activity and save a reusable rules configuration."""

import argparse
import json
import math
import tempfile
import time
from dataclasses import asdict, replace
from pathlib import Path

from .monitor import Monitor
from .scoring import Rules

MIN_ACTIVE_WINDOWS = 5


def recommend_threshold(counts: list[int], current: int):
    active = sorted(count for count in counts if count > 0)
    if len(active) < MIN_ACTIVE_WINDOWS:
        return current, None, len(active)
    percentile = active[math.ceil(.95 * len(active)) - 1]
    headroom = max(2, math.ceil(.2 * percentile))
    return max(current, percentile + headroom), percentile, len(active)


def capture(root: Path, rules: Rules, duration: float):
    windows = math.floor(duration / rules.window_seconds)
    if windows < MIN_ACTIVE_WINDOWS:
        raise ValueError(f"Record at least {MIN_ACTIVE_WINDOWS * rules.window_seconds:g} seconds for these rules.")
    with tempfile.TemporaryDirectory(prefix="detector-baseline-") as temp:
        database = Path(temp, "baseline.sqlite")
        with Monitor(root, database, rules) as monitor:
            print(f"Watching normal activity in {monitor.root} for {duration:g} seconds.", flush=True)
            start = time.time()
            time.sleep(duration)
            status = monitor.status()
            if not status["healthy"]:
                raise RuntimeError(status["error"] or "The observer stopped during calibration.")
        return monitor.history.window_counts(start, rules.window_seconds, windows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--watch", required=True, type=Path, help="directory to observe during normal work")
    parser.add_argument("--duration", type=float, default=60, help="seconds to record (default: 60)")
    parser.add_argument("--rules", type=Path, help="existing rules to use as a starting point")
    parser.add_argument("--output", type=Path, required=True, help="new path for the generated rules JSON")
    args = parser.parse_args()
    try:
        if not math.isfinite(args.duration) or args.duration <= 0:
            raise ValueError("Duration must be positive and finite.")
        if args.output.exists():
            raise FileExistsError(f"{args.output} already exists. Choose a new output path.")
        rules = Rules.load(args.rules)
        writes, renames = capture(args.watch, rules, args.duration)
        recommended = {}
        for name, counts in (("write_files", writes), ("rename_files", renames)):
            current = getattr(rules, name)
            threshold, percentile, active = recommend_threshold(counts, current)
            recommended[name] = threshold
            if percentile is None:
                print(f"{name}: kept {current} ({active} active windows; need {MIN_ACTIVE_WINDOWS}).")
            else:
                print(f"{name}: {current} to {threshold} (95th percentile {percentile}, {active} active windows).")
        settings = asdict(replace(rules, **recommended))
        with args.output.open("x", encoding="utf-8") as output:
            output.write(json.dumps(settings, indent=2) + "\n")
        print(f"Saved rules to {args.output}. Start the detector with --rules \"{args.output}\".")
    except KeyboardInterrupt:
        parser.exit(130, "Calibration canceled.\n")
    except (OSError, RuntimeError, TypeError, ValueError) as error:
        parser.exit(2, f"Calibration failed. {error}\n")


if __name__ == "__main__":
    main()
