import tempfile
import time
import unittest
from pathlib import Path

from detector.monitor import Monitor
from detector.scoring import Rules


class CanaryTests(unittest.TestCase):
    def wait_for(self, monitor, condition):
        deadline = time.monotonic() + 4
        while time.monotonic() < deadline:
            snapshot = monitor.history.snapshot(time.time())
            if condition(snapshot):
                return snapshot
            time.sleep(0.025)
        self.fail(f"Expected canary events in {snapshot}")

    def test_single_content_change_opens_high_risk_incident(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp, "watch")
            root.mkdir()
            decoy = root / "decoy.txt"
            decoy.write_bytes(b"initial")
            with Monitor(root, Path(temp, "events.sqlite"), Rules(), canaries=[Path(decoy.name)]) as monitor:
                self.assertEqual(monitor.canary_change("modified", decoy.name, None), (None, None))
                decoy.write_bytes(b"edited!")
                snapshot = self.wait_for(monitor, lambda state: state["incidents"])
                incident = monitor.history.incident(snapshot["incidents"][0]["id"])
                self.assertEqual(incident["level"], "high")
                self.assertEqual(incident["signals"][0]["files"], ["decoy.txt"])
                self.assertIn("content changed", {event["canary_change"] for event in incident["events"]})

    def test_rename_and_delete_are_reported(self):
        for action, expected in (("rename", "renamed"), ("delete", "deleted")):
            with self.subTest(action=action), tempfile.TemporaryDirectory() as temp:
                root = Path(temp, "watch")
                root.mkdir()
                decoy = root / "decoy.txt"
                decoy.write_bytes(b"initial")
                with Monitor(root, Path(temp, "events.sqlite"), Rules(), canaries=[Path(decoy.name)]) as monitor:
                    if action == "rename":
                        decoy.rename(root / "moved.txt")
                    else:
                        decoy.unlink()
                    snapshot = self.wait_for(monitor, lambda state: state["alerts"])
                    self.assertEqual(snapshot["alerts"][0]["level"], "high")
                    self.assertIn(expected, {event["canary_change"] for event in snapshot["events"]})

    def test_canary_must_be_inside_the_watched_folder(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp, "watch")
            root.mkdir()
            outside = Path(temp, "outside.txt")
            outside.write_text("outside", encoding="utf-8")
            monitor = Monitor(root, Path(temp, "events.sqlite"), Rules(), canaries=[Path("../outside.txt")])
            with self.assertRaisesRegex(ValueError, "relative"):
                with monitor:
                    self.fail("Outside canary accepted")
