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
                    path TEXT NOT NULL, destination TEXT, entropy_before REAL, entropy_after REAL, file_id TEXT,
                    canary_path TEXT, canary_change TEXT
                );
                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY, timestamp REAL NOT NULL, level TEXT NOT NULL,
                    score INTEGER NOT NULL, signals TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS incidents (
                    id INTEGER PRIMARY KEY,
                    started_at REAL NOT NULL, last_seen_at REAL NOT NULL, closed_at REAL,
                    first_event_id INTEGER NOT NULL, last_event_id INTEGER NOT NULL,
                    level TEXT NOT NULL, peak_score INTEGER NOT NULL, signals TEXT NOT NULL
                );
                CREATE UNIQUE INDEX IF NOT EXISTS incidents_one_open
                    ON incidents ((1)) WHERE closed_at IS NULL;
                CREATE INDEX IF NOT EXISTS events_timestamp ON events (timestamp);
            """)
            db.execute("BEGIN IMMEDIATE")
            db.execute("INSERT INTO monitor SELECT ? WHERE NOT EXISTS (SELECT 1 FROM monitor)", (str(root),))
            stored_root = db.execute("SELECT root FROM monitor").fetchone()["root"]
            if Path(stored_root) != root:
                raise ValueError(f"This database belongs to {stored_root}. Choose a separate database.")
            columns = {column["name"] for column in db.execute("PRAGMA table_info(events)")}
            for column in ("file_id", "canary_path", "canary_change"):
                if column not in columns:
                    db.execute(f"ALTER TABLE events ADD COLUMN {column} TEXT")

    @contextmanager
    def connection(self):
        db = sqlite3.connect(self.path)
        db.row_factory = sqlite3.Row
        try:
            with db:
                yield db
        finally:
            db.close()

    def record(self, event: Event, alert: Assessment | None, assessment: Assessment,
               previous_level: str, window_start: float):
        with self.connection() as db:
            row = db.execute(
                """INSERT INTO events (timestamp, kind, path, destination, entropy_before, entropy_after,
                                        file_id, canary_path, canary_change)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (event.timestamp, event.kind, event.path, event.destination,
                 event.entropy_before, event.entropy_after, event.file_id, event.canary_path, event.canary_change),
            )
            if alert is not None:
                db.execute(
                    "INSERT INTO alerts (timestamp, level, score, signals) VALUES (?, ?, ?, ?)",
                    (event.timestamp, alert.level, alert.score,
                     json.dumps([asdict(signal) for signal in alert.signals])),
                )
            if previous_level == "normal":
                db.execute("UPDATE incidents SET closed_at = ? WHERE closed_at IS NULL", (event.timestamp,))
            if assessment.level != "normal":
                self.record_incident(db, row.lastrowid, event.timestamp, assessment, window_start)

    def record_incident(self, db, event_id, timestamp, assessment, window_start):
        incident = db.execute(
            "SELECT id, peak_score FROM incidents WHERE closed_at IS NULL"
        ).fetchone()
        if incident is None:
            first = db.execute(
                """SELECT id, timestamp FROM events WHERE timestamp >= ? AND id <= ?
                   ORDER BY timestamp, id LIMIT 1""",
                (window_start, event_id),
            ).fetchone()
            db.execute(
                """INSERT INTO incidents
                   (started_at, last_seen_at, first_event_id, last_event_id, level, peak_score, signals)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (first["timestamp"], timestamp, first["id"], event_id, assessment.level,
                 assessment.score, json.dumps([asdict(signal) for signal in assessment.signals])),
            )
        else:
            db.execute(
                "UPDATE incidents SET last_seen_at = ?, last_event_id = ? WHERE id = ?",
                (timestamp, event_id, incident["id"]),
            )
            if assessment.score > incident["peak_score"]:
                db.execute(
                    "UPDATE incidents SET peak_score = ?, level = ?, signals = ? WHERE id = ?",
                    (assessment.score, assessment.level,
                     json.dumps([asdict(signal) for signal in assessment.signals]), incident["id"]),
                )

    def close_incident(self, timestamp: float | None = None):
        with self.connection() as db:
            db.execute(
                "UPDATE incidents SET closed_at = COALESCE(?, last_seen_at) WHERE closed_at IS NULL",
                (timestamp,),
            )

    def incident(self, incident_id: int):
        with self.connection() as db:
            db.execute("BEGIN")
            incident = db.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            if incident is None:
                return None
            result = self.decode_incident(incident)
            events = db.execute(
                "SELECT * FROM events WHERE id BETWEEN ? AND ? ORDER BY id DESC LIMIT 201",
                (incident["first_event_id"], incident["last_event_id"]),
            ).fetchall()
            result["timeline_truncated"] = len(events) > 200
            result["events"] = [dict(row) for row in reversed(events[:200])]
            result["file_count"] = db.execute(
                """SELECT COUNT(DISTINCT COALESCE(file_id, path)) FROM events
                   WHERE id BETWEEN ? AND ?""",
                (incident["first_event_id"], incident["last_event_id"]),
            ).fetchone()[0]
        return result

    def window_counts(self, start: float, seconds: float, windows: int):
        writes = [0] * windows
        renames = [0] * windows
        with self.connection() as db:
            rows = db.execute(
                """SELECT CAST((timestamp - :start) / :width AS INTEGER) AS bucket,
                          COUNT(DISTINCT CASE WHEN kind IN ('created', 'modified')
                                              THEN COALESCE(file_id, path) END) AS writes,
                          COUNT(DISTINCT CASE WHEN kind = 'renamed'
                                              THEN COALESCE(file_id, destination, path) END) AS renames
                   FROM events WHERE timestamp >= :start AND timestamp < :end
                   GROUP BY bucket""",
                {"start": start, "width": seconds, "end": start + windows * seconds},
            )
            for row in rows:
                writes[row["bucket"]] = row["writes"]
                renames[row["bucket"]] = row["renames"]
        return writes, renames

    @staticmethod
    def decode_incident(row):
        result = dict(row)
        result["signals"] = json.loads(result["signals"])
        return result

    def snapshot(self, now: float):
        with self.connection() as db:
            db.execute("BEGIN")
            events = [dict(row) for row in db.execute("SELECT * FROM events ORDER BY id DESC LIMIT 30")]
            alerts = [dict(row) for row in db.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT 20")]
            incidents = [self.decode_incident(row) for row in db.execute(
                "SELECT * FROM incidents ORDER BY id DESC LIMIT 10"
            )]
            counts = [dict(row) for row in db.execute(
                """SELECT CAST(timestamp AS INTEGER) AS second, COUNT(*) AS count
                   FROM events WHERE timestamp >= ?
                   GROUP BY second ORDER BY second""",
                (int(now) - 59,),
            )]
        for alert in alerts:
            alert["signals"] = json.loads(alert["signals"])
        return {"events": events, "alerts": alerts, "incidents": incidents, "activity": counts}
