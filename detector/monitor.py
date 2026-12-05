"""Capture file events and compare bounded samples from successive versions."""

import logging
import os
import stat
import time
from dataclasses import asdict, replace
from hashlib import sha256
from pathlib import Path
from threading import Lock
from uuid import uuid4

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from .scoring import Event, Rules, Scorer, shannon_entropy
from .storage import History

SAMPLE_BYTES = 4096
CANARY_MAX_BYTES = 65536
LEVELS = {"normal": 0, "suspicious": 1, "high": 2}


class Monitor(FileSystemEventHandler):
    def __init__(self, root: Path, database: Path, rules: Rules, *, canaries=()):
        self.root = root.resolve(strict=True)
        if not self.root.is_dir():
            raise ValueError("The monitored path must be a directory.")
        database = database.resolve()
        if database.is_relative_to(self.root):
            raise ValueError("Store the event database outside the monitored directory.")
        self.history = History(database, self.root)
        self.scorer = Scorer(rules)
        self.canary_paths = tuple(canaries)
        self.canary_hashes: dict[str, bytes] = {}
        self.samples: dict[str, float] = {}
        self.file_ids: dict[str, str] = {}
        self.last_alert: dict[str, float] = {}
        self.incident_active = False
        self.lock = Lock()
        self.observer = Observer()
        self.error: str | None = None

    def __enter__(self):
        for path in self.canary_paths:
            if path.is_absolute() or ".." in path.parts:
                raise ValueError("Canary paths must be relative to the watched directory.")
            relative = self.relative_path(str(self.root / path))
            fingerprint = self.canary_fingerprint(relative) if relative else None
            if fingerprint is None or fingerprint == b"":
                raise ValueError(f"Canary {path} must be a readable regular file of at most 64 KiB.")
            self.canary_hashes[os.path.normcase(relative)] = fingerprint
        self.history.close_incident()
        for folder, _, filenames in os.walk(self.root):
            for filename in filenames:
                path = self.relative_path(str(Path(folder, filename)))
                if path is not None and (entropy := self.sample(path)) is not None:
                    self.samples[path] = entropy
        self.observer.schedule(self, str(self.root), recursive=True)
        self.observer.start()
        return self

    def __exit__(self, *_exc):
        self.observer.stop()
        self.observer.join()
        if self.incident_active:
            self.history.close_incident(time.time())

    def relative_path(self, raw: str) -> str | None:
        if not raw:
            return None
        path = Path(raw)
        try:
            if not path.resolve().is_relative_to(self.root):
                return None
            return path.relative_to(self.root).as_posix()
        except (OSError, RuntimeError, ValueError):
            return None

    def sample(self, relative_path: str) -> float | None:
        path = self.root / relative_path
        try:
            if not path.resolve(strict=True).is_relative_to(self.root):
                return None
            if not stat.S_ISREG(path.lstat().st_mode):
                return None
            with path.open("rb") as stream:
                return shannon_entropy(stream.read(SAMPLE_BYTES))
        except (OSError, RuntimeError):
            return None

    def on_any_event(self, event):
        if event.is_directory or event.event_type not in ("created", "modified", "moved", "deleted"):
            return
        source = self.relative_path(event.src_path)
        destination = self.relative_path(event.dest_path) if event.event_type == "moved" else None
        with self.lock:
            try:
                self.handle_event(event.event_type, source, destination)
            except Exception as error:
                self.error = f"{type(error).__name__}: {error}"
                logging.exception("Could not process a file event")

    def canary_fingerprint(self, path: str) -> bytes | None:
        target = self.root / path
        try:
            if not target.resolve(strict=True).is_relative_to(self.root):
                return None
            if not stat.S_ISREG(target.lstat().st_mode):
                return None
            with target.open("rb") as stream:
                contents = stream.read(CANARY_MAX_BYTES + 1)
        except (OSError, RuntimeError):
            return None
        if len(contents) > CANARY_MAX_BYTES:
            return b""
        return sha256(contents).digest()

    def canary_change(self, kind, source, destination):
        expected = self.canary_hashes.get(os.path.normcase(source)) if source is not None else None
        if expected is not None and kind in ("deleted", "moved"):
            return source, "deleted" if kind == "deleted" else "renamed"
        path = destination or source
        expected = self.canary_hashes.get(os.path.normcase(path)) if path is not None else None
        if expected is not None:
            current = self.canary_fingerprint(path)
            if current is not None and current != expected:
                return path, "content changed"
        return None, None

    def handle_event(self, kind: str, source: str | None, destination: str | None):
        canary_path, canary_change = self.canary_change(kind, source, destination)
        if kind == "deleted" or (kind == "moved" and destination is None):
            if source is None:
                return
            self.samples.pop(source, None)
            file_id = self.file_ids.pop(source, None)
            if canary_change is None:
                return
            event = Event(time.time(), "deleted" if kind == "deleted" else "moved out", source,
                          file_id=file_id)
        elif source is None and destination is None:
            return
        elif kind == "moved" and source is not None:
            previous_sample = self.samples.pop(source, None)
            file_id = self.file_ids.pop(source, None) or uuid4().hex
            self.file_ids[destination] = file_id
            self.samples.pop(destination, None)
            self.update_sample(destination, previous_sample)
            event = Event(time.time(), "renamed", source, destination, file_id=file_id)
        else:
            path = destination or source
            if path not in self.file_ids:
                self.file_ids[path] = uuid4().hex
            previous_sample = self.samples.get(path)
            current_sample = self.update_sample(path)
            event = Event(time.time(), "created" if kind == "moved" else kind,
                          path, entropy_before=previous_sample, entropy_after=current_sample,
                          file_id=self.file_ids[path])

        event = replace(event, canary_path=canary_path, canary_change=canary_change)
        now = event.timestamp
        previous = self.scorer.assess(now)
        self.scorer.add(event)
        current = self.scorer.assess(now)
        last_alert = self.last_alert.get(current.level, float("-inf"))
        escalated = LEVELS[current.level] > LEVELS[previous.level]
        sustained = current.level == previous.level and now - last_alert >= self.scorer.rules.alert_cooldown
        alert = current if current.level != "normal" and (escalated or sustained) else None
        self.history.record(event, alert, current, previous.level, self.scorer.events[0].timestamp)
        self.incident_active = current.level != "normal"
        if alert is not None:
            self.last_alert[current.level] = now

    def update_sample(self, path: str, fallback: float | None = None) -> float | None:
        current = self.sample(path)
        value = current if current is not None else fallback
        if value is not None:
            self.samples[path] = value
        return current

    def status(self):
        with self.lock:
            now = time.time()
            assessment = self.scorer.assess(now)
            if self.incident_active and assessment.level == "normal":
                self.history.close_incident(now)
                self.incident_active = False
            state = asdict(assessment)
            state["healthy"] = self.observer.is_alive() and self.error is None
            state["error"] = self.error
            return state
