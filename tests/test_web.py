import tempfile
import unittest
from pathlib import Path

from detector.monitor import Monitor
from detector.scoring import Rules
from detector.web import create_app


class DashboardTests(unittest.TestCase):
    def test_dashboard_and_read_only_status(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary, "watch")
            root.mkdir()
            with Monitor(root, Path(temporary, "events.sqlite"), Rules()) as monitor:
                client = create_app(monitor).test_client()
                home = client.get("/")
                self.assertEqual(home.status_code, 200)
                self.assertIn(b"Ransomware Behavior Detector", home.data)
                for asset in ("dashboard.css", "dashboard.js"):
                    with client.get(f"/static/{asset}") as response:
                        self.assertEqual(response.status_code, 200)
                status = client.get("/api/status")
                self.assertEqual(status.headers["Cache-Control"], "no-store")
                self.assertEqual(status.json["status"]["level"], "normal")
                self.assertTrue(status.json["status"]["healthy"])
                self.assertEqual(status.json["alerts"], [])
                self.assertEqual(client.post("/api/status").status_code, 405)
