"""SQLite persistence for a single monitored directory per database."""

import json
import sqlite3
from contextlib import contextmanager
from dataclasses import asdict
from pathlib import Path

from .scoring import Assessment, Event


class History:
    def __init__(self, path: Path, root: Path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        with self.connection() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript("""
                CREATE TABLE IF NOT EXISTS monitor (root TEXT PRIMARY KEY);
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY, timestamp REAL NOT NULL, kind TEXT NOT NULL,
                    path TEXT NOT NULL, destination TEXT, entropy_before REAL, entropy_after REAL, file_id TEXT
                );
                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY, timestamp REAL NOT NULL, level TEXT NOT NULL,
                    score INTEGER NOT NULL, signals TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS events_timestamp ON events (timestamp);
            """)
            db.execute("BEGIN IMMEDIATE")
            db.execute("INSERT INTO monitor SELECT ? WHERE NOT EXISTS (SELECT 1 FROM monitor)", (str(root),))
            stored_root = db.execute("SELECT root FROM monitor").fetchone()["root"]
            if Path(stored_root) != root:
                raise ValueError(f"This database belongs to {stored_root}. Choose a separate database.")
            if "file_id" not in {column["name"] for column in db.execute("PRAGMA table_info(events)")}:
                db.execute("ALTER TABLE events ADD COLUMN file_id TEXT")

    @contextmanager
    def connection(self):
        db = sqlite3.connect(self.path)
        db.row_factory = sqlite3.Row
        try:
            with db:
                yield db
        finally:
            db.close()

    def record(self, event: Event, alert: Assessment | None):
        with self.connection() as db:
            db.execute(
                """INSERT INTO events (timestamp, kind, path, destination, entropy_before, entropy_after, file_id)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (event.timestamp, event.kind, event.path, event.destination,
                 event.entropy_before, event.entropy_after, event.file_id),
            )
            if alert is not None:
                db.execute(
                    "INSERT INTO alerts (timestamp, level, score, signals) VALUES (?, ?, ?, ?)",
                    (event.timestamp, alert.level, alert.score,
                     json.dumps([asdict(signal) for signal in alert.signals])),
                )

    def snapshot(self, now: float):
        with self.connection() as db:
            events = [dict(row) for row in db.execute("SELECT * FROM events ORDER BY id DESC LIMIT 30")]
            alerts = [dict(row) for row in db.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT 20")]
            counts = [dict(row) for row in db.execute(
                """SELECT CAST(timestamp AS INTEGER) AS second, COUNT(*) AS count
                   FROM events WHERE timestamp >= ?
                   GROUP BY second ORDER BY second""",
                (int(now) - 59,),
            )]
        for alert in alerts:
            alert["signals"] = json.loads(alert["signals"])
        return {"events": events, "alerts": alerts, "activity": counts}
