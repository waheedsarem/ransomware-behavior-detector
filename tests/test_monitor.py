import tempfile
import time
import unittest
from pathlib import Path

from detector.monitor import Monitor
from detector.scoring import Rules


class MonitorTests(unittest.TestCase):
    def test_live_entropy_alert_and_persistence(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp, "watch")
            root.mkdir()
            sample = root / "sample.bin"
            sample.write_bytes(b"A" * 4096)
            rules = Rules(write_files=1, entropy_files=1)
            database = Path(temp, "events.sqlite")
            with Monitor(root, database, rules) as monitor:
                sample.write_bytes(bytes(range(256)) * 16)
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    snapshot = monitor.history.snapshot(time.time())
                    if any(alert["level"] == "high" for alert in snapshot["alerts"]):
                        break
                    time.sleep(0.025)
                else:
                    self.fail(f"Expected a live entropy alert, got {snapshot}")
                alert = next(alert for alert in snapshot["alerts"] if alert["level"] == "high")
                self.assertEqual(alert["signals"][1]["files"], ["sample.bin"])
                sample.rename(root / "renamed.bin")
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    snapshot = monitor.history.snapshot(time.time())
                    if any(event["destination"] == "renamed.bin" for event in snapshot["events"]):
                        break
                    time.sleep(0.025)
                else:
                    self.fail(f"Expected a live rename event, got {snapshot}")
            reopened = Monitor(root, database, rules)
            snapshot = reopened.history.snapshot(time.time())
            self.assertTrue(snapshot["alerts"])
            rewrite = next(event for event in snapshot["events"] if event["kind"] == "modified")
            moved = next(event for event in snapshot["events"] if event["kind"] == "renamed")
            self.assertEqual(rewrite["file_id"], moved["file_id"])

    def test_rejects_database_inside_monitored_root(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            with self.assertRaisesRegex(ValueError, "outside"):
                Monitor(root, root / "events.sqlite", Rules())
