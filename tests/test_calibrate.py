import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from detector.calibrate import main, recommend_threshold
from detector.monitor import Monitor
from detector.scoring import Rules


class CalibrationTests(unittest.TestCase):
    def test_sparse_activity_uses_fallback(self):
        self.assertEqual(recommend_threshold([0, 40, 41, 42, 43], 12), (12, None, 4))

    def test_active_windows_add_headroom_without_lowering_existing_setting(self):
        self.assertEqual(recommend_threshold([13, 14, 15, 15, 20, 0], 12), (24, 20, 5))
        self.assertEqual(recommend_threshold([1, 1, 1, 2, 2], 12), (12, 2, 5))

    def test_counts_distinct_files_per_complete_window(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp, "watch")
            root.mkdir()
            monitor = Monitor(root, Path(temp, "events.sqlite"), Rules())
            with patch("detector.monitor.time.time", side_effect=[9, 10, 11, 12, 15, 20]):
                monitor.handle_event("created", "outside.bin", None)
                monitor.handle_event("created", "sample.bin", None)
                monitor.handle_event("modified", "sample.bin", None)
                monitor.handle_event("moved", "sample.bin", "sample-renamed.bin")
                monitor.handle_event("modified", "sample-renamed.bin", None)
                monitor.handle_event("created", "outside-after.bin", None)
            self.assertEqual(monitor.history.window_counts(10, 5, 2), ([1, 1], [1, 0]))

    def test_cli_output_loads_as_rules(self):
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp, "rules.json")
            args = ["calibrate", "--watch", temp, "--output", str(output)]
            with patch("sys.argv", args), patch("detector.calibrate.capture", return_value=([20] * 5, [0] * 5)):
                main()
            result = Rules.load(output)
            self.assertEqual((result.write_files, result.rename_files), (24, 8))
