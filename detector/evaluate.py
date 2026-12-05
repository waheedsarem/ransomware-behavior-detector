"""Run labeled disposable workloads and report detection and process metrics."""

import argparse
import json
import statistics
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path

import psutil

from .demo import FIXTURE_COUNT, SCENARIOS, create_fixtures, run_scenario
from .monitor import Monitor
from .scoring import Rules

SUSPICIOUS_SCENARIOS = {"rename-burst", "entropy-burst", "canary-touch"}
CANARY_SCENARIOS = ("backup", "canary-touch", "entropy-burst")


@dataclass(frozen=True)
class Result:
    scenario: str
    expected_high: bool
    alerted_high: bool
    high_signals: tuple[str, ...]
    latency_ms: float | None
    cpu_percent: float
    idle_rss_mib: float
    peak_rss_mib: float


def run_trial(scenario: str, rules: Rules, observe_seconds: float, process: psutil.Process,
              *, canary_enabled: bool | None = None):
    with tempfile.TemporaryDirectory(prefix="detector-evaluation-") as temporary:
        parent = Path(temporary)
        root = parent / "watch"
        root.mkdir()
        count = 1 if scenario in ("normal", "canary-touch") else FIXTURE_COUNT
        fixtures = create_fixtures(root, count)
        decoy = root / "decoy.txt"
        if canary_enabled is not None:
            decoy.write_bytes(b"Disposable baseline\n")
        canaries = [Path(decoy.name)] if canary_enabled else []
        with Monitor(root, parent / "events.sqlite", rules, canaries=canaries) as monitor:
            idle_rss = peak_rss = process.memory_info().rss
            process.cpu_percent()
            started_at = time.time()
            if scenario == "canary-touch":
                decoy.write_bytes(b"Disposable test change\n")
            else:
                run_scenario(scenario, fixtures)
            deadline = time.monotonic() + observe_seconds
            while time.monotonic() < deadline:
                peak_rss = max(peak_rss, process.memory_info().rss)
                time.sleep(0.025)
            cpu_percent = process.cpu_percent()
            status = monitor.status()
            if not status["healthy"]:
                raise RuntimeError(status["error"] or "The file observer stopped during evaluation.")
            alerts = monitor.history.snapshot(time.time())["alerts"]

    high = next((alert for alert in reversed(alerts) if alert["level"] == "high"), None)
    return Result(
        scenario, scenario in SUSPICIOUS_SCENARIOS, high is not None,
        tuple(signal["label"] for signal in high["signals"]) if high else (),
        round((high["timestamp"] - started_at) * 1000, 1) if high else None,
        cpu_percent, round(idle_rss / 2**20, 2), round(peak_rss / 2**20, 2),
    )


def summarize(results: list[Result]):
    tp = sum(result.expected_high and result.alerted_high for result in results)
    fp = sum(not result.expected_high and result.alerted_high for result in results)
    tn = sum(not result.expected_high and not result.alerted_high for result in results)
    fn = sum(result.expected_high and not result.alerted_high for result in results)
    latencies = [
        result.latency_ms
        for result in results
        if result.expected_high and result.latency_ms is not None
    ]
    return {
        "true_positives": tp,
        "false_positives": fp,
        "true_negatives": tn,
        "false_negatives": fn,
        "precision": tp / (tp + fp) if tp + fp else None,
        "recall": tp / (tp + fn) if tp + fn else None,
        "false_positive_rate": fp / (fp + tn) if fp + tn else None,
        "median_true_positive_latency_ms": round(statistics.median(latencies), 1) if latencies else None,
        "mean_process_cpu_percent": round(statistics.mean(result.cpu_percent for result in results), 2),
        "peak_process_rss_mib": max(result.peak_rss_mib for result in results),
        "largest_sampled_rss_increase_mib": round(
            max(result.peak_rss_mib - result.idle_rss_mib for result in results), 2
        ),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeats", type=int, default=3, help="number of trials per scenario")
    parser.add_argument("--rules", type=Path, help="JSON file containing rules overrides")
    parser.add_argument("--observe-seconds", type=float, default=1.0, help="observation after each workload")
    parser.add_argument("--compare-canary", action="store_true",
                        help="compare canary monitoring on and off using the same workloads")
    args = parser.parse_args()
    if args.repeats < 1 or not (0 < args.observe_seconds < float("inf")):
        parser.error("repeats and observation time must be positive and finite")
    try:
        rules = Rules.load(args.rules)
        process = psutil.Process()
        if args.compare_canary:
            report = {}
            for label, enabled in (("canary_disabled", False), ("canary_enabled", True)):
                results = [
                    run_trial(scenario, rules, args.observe_seconds, process, canary_enabled=enabled)
                    for _ in range(args.repeats)
                    for scenario in CANARY_SCENARIOS
                ]
                report[label] = {"summary": summarize(results), "trials": [asdict(row) for row in results]}
        else:
            results = [
                run_trial(scenario, rules, args.observe_seconds, process)
                for _ in range(args.repeats)
                for scenario in SCENARIOS
            ]
            report = {"summary": summarize(results), "trials": [asdict(row) for row in results]}
    except (OSError, RuntimeError, TypeError, ValueError) as error:
        parser.exit(2, f"Evaluation failed. {error}\n")
    print(json.dumps({
        "high_risk_is_positive": True,
        "rules": asdict(rules),
        "observation_seconds": args.observe_seconds,
        **report,
    }, indent=2))


if __name__ == "__main__":
    main()
