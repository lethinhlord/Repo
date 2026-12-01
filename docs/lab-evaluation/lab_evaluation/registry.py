from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path

from .common import canonical, digest, load, save, utc


class Registry:
    """Durable, append-only consumption state outside disposable report directories.

    This protects routine retries, not an administrator rolling back the whole host.
    """

    def __init__(self, root, protocol, *, create=False):
        root = Path(root).absolute()
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.path = root / (protocol["experiment_id"] + ".sqlite3")
        self.anchor = self.path.with_suffix(".anchor.json")
        self.head = self.path.with_suffix(".head.json")
        self.protocol_hash = digest(protocol)
        if create:
            with self.path.open("xb"):
                pass
            save(self.anchor, {"protocol_sha256": self.protocol_hash})
        if not self.path.is_file() or not self.anchor.is_file():
            raise ValueError("registry/anchor missing; never reinitialize an existing experiment")
        if load(self.anchor)["protocol_sha256"] != self.protocol_hash:
            raise ValueError("protocol commitment differs from external registry")
        self.db = sqlite3.connect(self.path, timeout=10)
        self.db.execute("PRAGMA synchronous=FULL")
        if create:
            self.db.executescript("""
                CREATE TABLE events(id INTEGER PRIMARY KEY,kind TEXT UNIQUE,body TEXT NOT NULL);
                CREATE TRIGGER no_event_update BEFORE UPDATE ON events
                BEGIN SELECT RAISE(ABORT,'append only'); END;
                CREATE TRIGGER no_event_delete BEFORE DELETE ON events
                BEGIN SELECT RAISE(ABORT,'append only'); END;
            """)
            self.put("REGISTERED", {"protocol_sha256": self.protocol_hash})
        self.check()

    def check(self):
        previous = None
        rows = self.db.execute("SELECT kind,body FROM events ORDER BY id").fetchall()
        for kind, body in rows:
            entry = json.loads(body)
            if (
                entry["previous"] != previous
                or entry["protocol"] != self.protocol_hash
                or entry.get("kind") != kind
            ):
                raise ValueError("evaluation registry chain is corrupt")
            previous = digest(entry)
        if not rows or rows[0][0] != "REGISTERED":
            raise ValueError("evaluation registry is empty/truncated")
        if not self.head.is_file() or load(self.head) != {"tail": previous, "count": len(rows)}:
            raise ValueError("evaluation registry tail differs from durable head")

    def get(self, key):
        row = self.db.execute("SELECT body FROM events WHERE kind=?", (key,)).fetchone()
        return json.loads(row[0])["value"] if row else None

    def put(self, key, value):
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            last = self.db.execute("SELECT body FROM events ORDER BY id DESC LIMIT 1").fetchone()
            previous = digest(json.loads(last[0])) if last else None
            entry = {
                "kind": key,
                "previous": previous,
                "protocol": self.protocol_hash,
                "at": utc(),
                "value": value,
            }
            self.db.execute(
                "INSERT INTO events(kind,body) VALUES (?,?)", (key, canonical(entry).decode())
            )
            count = self.db.execute("SELECT count(*) FROM events").fetchone()[0]
        temporary = self.head.with_suffix(".head.tmp")
        save(temporary, {"tail": digest(entry), "count": count})
        os.replace(temporary, self.head)
