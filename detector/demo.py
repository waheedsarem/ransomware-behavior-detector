"""Generate controlled file activity using newly created disposable fixtures."""

import argparse
import shutil
import tempfile
import time
from pathlib import Path

from .scoring import Rules

SCENARIOS = ("normal", "bulk-copy", "backup", "rename-burst", "entropy-burst")
FIXTURE_COUNT = 16
BASE_SAMPLE = b"A" * 4096
VARIED_SAMPLE = bytes(range(256)) * 16


def create_fixtures(folder: Path, count: int) -> tuple[Path, ...]:
    files = tuple(folder / f"sample-{index:02}.bin" for index in range(count))
    for file in files:
        with file.open("xb") as stream:
            stream.write(BASE_SAMPLE)
    return files


def run_scenario(scenario: str, fixtures: tuple[Path, ...]):
    if scenario == "normal":
        fixtures[0].write_bytes(b"B" * len(BASE_SAMPLE))
    elif scenario in ("bulk-copy", "backup"):
        for file in fixtures:
            copy = file.with_suffix(".copy" if scenario == "bulk-copy" else ".staged")
            shutil.copyfile(file, copy)
            if scenario == "backup":
                copy.rename(file.with_suffix(".backup"))
    elif scenario == "rename-burst":
        for file in fixtures:
            file.write_bytes(b"B" * len(BASE_SAMPLE))
        for file in fixtures:
            file.rename(file.with_suffix(".renamed"))
    elif scenario == "entropy-burst":
        for file in fixtures:
            file.write_bytes(VARIED_SAMPLE)
    else:
        raise ValueError(f"Unknown scenario {scenario!r}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scenario", choices=SCENARIOS)
    parser.add_argument("--watch", required=True, type=Path, help="monitored test directory")
    parser.add_argument("--rules", type=Path, help="same rules file as the running detector")
    args = parser.parse_args()
    try:
        rules = Rules.load(args.rules)
        root = args.watch.resolve(strict=True)
        with tempfile.TemporaryDirectory(prefix="detector-demo-", dir=root) as temp:
            count = 1 if args.scenario == "normal" else FIXTURE_COUNT
            fixtures = create_fixtures(Path(temp), count)
            print(f"Prepared {count} disposable file(s) in {temp}", flush=True)
            print("Waiting for setup events to pass out of the detection window.", flush=True)
            time.sleep(rules.window_seconds + 1)
            run_scenario(args.scenario, fixtures)
            print(f"Finished {args.scenario}. Check the dashboard and recent alerts.", flush=True)
            time.sleep(min(rules.window_seconds, 2))
    except (OSError, TypeError, ValueError) as error:
        parser.exit(2, f"Demo failed. {error}\n")


if __name__ == "__main__":
    main()
