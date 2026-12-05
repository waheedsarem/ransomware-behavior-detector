import tempfile
import unittest
from pathlib import Path

from detector.demo import BASE_SAMPLE, VARIED_SAMPLE, create_fixtures, run_scenario
from detector.evaluate import Result, summarize


class EvaluationTests(unittest.TestCase):
    def test_confusion_matrix_and_alert_latency(self):
        results = [
            Result("normal", False, False, (), None, 2, 30, 31),
            Result("backup", False, True, ("File rename burst",), 20, 4, 30, 32),
            Result("rename-burst", True, False, (), None, 6, 30, 31),
            Result("entropy-burst", True, True, ("Sample entropy increased",), 30, 8, 30, 33),
        ]
        summary = summarize(results)
        self.assertEqual(summary["precision"], 0.5)
        self.assertEqual(summary["recall"], 0.5)
        self.assertEqual(summary["false_positive_rate"], 0.5)
        self.assertEqual(summary["median_true_positive_latency_ms"], 30)
        self.assertEqual(summary["largest_sampled_rss_increase_mib"], 3)

    def test_entropy_scenario_writes_disposable_fixture(self):
        with tempfile.TemporaryDirectory() as temp:
            parent = Path(temp)
            outside = parent / "untouched.bin"
            outside.write_bytes(BASE_SAMPLE)
            demo = parent / "demo"
            demo.mkdir()
            fixtures = create_fixtures(demo, 1)
            run_scenario("entropy-burst", fixtures)
            self.assertEqual(fixtures[0].read_bytes(), VARIED_SAMPLE)
            self.assertEqual(outside.read_bytes(), BASE_SAMPLE)
