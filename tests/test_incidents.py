import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from detector.monitor import Monitor
from detector.scoring import Rules
from detector.web import create_app


class IncidentTests(unittest.TestCase):
    def test_episode_groups_escalation_and_lists_renamed_file_once(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp, "watch")
            root.mkdir()
            (root / "original.bin").write_bytes(b"A" * 4096)
            rules = Rules(write_files=1, rename_files=1, rewrite_rename_files=1)
            monitor = Monitor(root, Path(temp, "events.sqlite"), rules)
            with patch("detector.monitor.time.time", side_effect=[10, 11, 12, 17, 20]):
                monitor.handle_event("modified", "original.bin", None)
                (root / "original.bin").rename(root / "changed.bin")
                monitor.handle_event("moved", "original.bin", "changed.bin")
                monitor.handle_event("modified", "changed.bin", None)
                self.assertEqual(monitor.status()["level"], "normal")
                monitor.handle_event("modified", "changed.bin", None)

            client = create_app(monitor).test_client()
            snapshot = client.get("/api/status").json
            closed = snapshot["incidents"][1]
            self.assertEqual((closed["started_at"], closed["last_seen_at"], closed["closed_at"]), (10, 12, 17))
            self.assertEqual((closed["level"], closed["peak_score"]), ("high", 5))
            timeline = client.get(f"/api/incidents/{closed['id']}").json
            self.assertEqual(timeline["file_count"], 1)
            self.assertEqual([event["kind"] for event in timeline["events"]], ["modified", "renamed", "modified"])
            self.assertEqual(len({event["file_id"] for event in timeline["events"]}), 1)
            self.assertEqual(client.get("/api/incidents/999").status_code, 404)

    def test_existing_event_history_survives_schema_upgrade(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp, "watch")
            root.mkdir()
            database = Path(temp, "events.sqlite")
            with closing(sqlite3.connect(database)) as db:
                db.executescript("""
                    CREATE TABLE events (
                        id INTEGER PRIMARY KEY, timestamp REAL NOT NULL, kind TEXT NOT NULL,
                        path TEXT NOT NULL, destination TEXT, entropy_before REAL, entropy_after REAL
                    );
                    INSERT INTO events (timestamp, kind, path) VALUES (1, 'created', 'old.txt');
                """)
            monitor = Monitor(root, database, Rules())
            original = monitor.history.snapshot(10)["events"][0]
            self.assertEqual(original["path"], "old.txt")
            self.assertIsNone(original["file_id"])
