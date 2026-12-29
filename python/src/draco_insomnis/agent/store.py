"""The agent's SQLite store (docs/adr/0013): numbered migrations, forward only, and a sealed record."""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import sqlite3
import threading
import time
from typing import Iterator, Optional, Tuple

MIGRATIONS = (
    ("0001_files", """
CREATE TABLE draco_files (
    id TEXT PRIMARY KEY,
    path TEXT NOT NULL UNIQUE,
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL,
    mtime INTEGER NOT NULL,
    inode INTEGER NOT NULL DEFAULT 0,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    last_scan INTEGER,
    scan_result TEXT,
    signature TEXT,
    engine_version TEXT,
    priority INTEGER NOT NULL DEFAULT 2,
    risk_score INTEGER DEFAULT 0,
    deleted INTEGER DEFAULT 0
);
CREATE INDEX idx_draco_files_sha256 ON draco_files(sha256);
CREATE INDEX idx_draco_files_mtime ON draco_files(mtime);
CREATE INDEX idx_draco_files_last_scan ON draco_files(last_scan);
CREATE INDEX idx_draco_files_result ON draco_files(scan_result);
"""),
    ("0002_scan_history", """
CREATE TABLE draco_scan_history (
    id TEXT PRIMARY KEY,
    file_id TEXT NOT NULL,
    scanned_at INTEGER NOT NULL,
    engine TEXT NOT NULL,
    engine_version TEXT,
    result TEXT NOT NULL,
    signature TEXT,
    detail TEXT,
    duration_ms INTEGER,
    FOREIGN KEY(file_id) REFERENCES draco_files(id) ON DELETE CASCADE
);
CREATE INDEX idx_scan_history_file ON draco_scan_history(file_id);
CREATE INDEX idx_scan_history_date ON draco_scan_history(scanned_at);
"""),
    ("0003_quarantine", """
CREATE TABLE draco_quarantine (
    id TEXT PRIMARY KEY,
    file_id TEXT,
    original_path TEXT NOT NULL,
    quarantine_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL,
    mode INTEGER NOT NULL,
    uid INTEGER NOT NULL,
    gid INTEGER NOT NULL,
    detected_signature TEXT,
    reason TEXT,
    quarantined_at INTEGER NOT NULL,
    quarantined_by TEXT NOT NULL,
    restored INTEGER DEFAULT 0,
    restored_at INTEGER,
    restored_by TEXT,
    deleted_at INTEGER,
    deleted_by TEXT,
    FOREIGN KEY(file_id) REFERENCES draco_files(id)
);
CREATE INDEX idx_quarantine_active ON draco_quarantine(restored, deleted_at);
"""),
    ("0004_scan_queue", """
CREATE TABLE draco_scan_queue (
    id TEXT PRIMARY KEY,
    file_id TEXT NOT NULL,
    priority INTEGER NOT NULL,
    status TEXT NOT NULL,
    queued_at INTEGER NOT NULL,
    attempts INTEGER DEFAULT 0,
    started_at INTEGER,
    completed_at INTEGER,
    FOREIGN KEY(file_id) REFERENCES draco_files(id) ON DELETE CASCADE
);
CREATE INDEX idx_scan_queue_scheduler ON draco_scan_queue(status, priority, queued_at);
CREATE INDEX idx_scan_queue_file ON draco_scan_queue(file_id, status);
"""),
    ("0005_engine_status", """
CREATE TABLE draco_engine_status (
    engine TEXT PRIMARY KEY,
    engine_version TEXT,
    signatures_version TEXT,
    signatures_updated_at INTEGER,
    last_health_check INTEGER,
    health TEXT
);
"""),
    ("0006_events", """
CREATE TABLE draco_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at INTEGER NOT NULL,
    kind TEXT NOT NULL,
    data TEXT NOT NULL,
    prev TEXT NOT NULL,
    seal TEXT NOT NULL
);
CREATE INDEX idx_events_kind ON draco_events(kind, at);
"""),
    ("0007_scans", """
CREATE TABLE draco_scans (
    id TEXT PRIMARY KEY,
    target TEXT NOT NULL,
    mode TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    finished_at INTEGER,
    result TEXT,
    signature TEXT,
    counts TEXT,
    error TEXT
);
"""),
    # D4: the file's mode, the entropy of its first 64 KB, and the factors of its risk score.
    ("0008_risk", """
ALTER TABLE draco_files ADD COLUMN mode INTEGER NOT NULL DEFAULT 0;
ALTER TABLE draco_files ADD COLUMN entropy REAL;
ALTER TABLE draco_files ADD COLUMN risk_factors TEXT;
CREATE INDEX idx_draco_files_risk ON draco_files(risk_score)
"""),
    # Tuned on real hosts (2-dic): obfuscation is the longest base64 or \xNN run in the ASCII text, so every
    # file is measured and scored again.
    ("0009_encoded_run", """
ALTER TABLE draco_files ADD COLUMN encoded_run INTEGER;
UPDATE draco_files SET entropy = NULL, risk_factors = NULL
"""),
    # D5/D6: behaviour alerts (one row per distinct alert, seen again = a counter) and the baseline of
    # persistence and listening ports, so a change while the agent was stopped is still found.
    ("0010_behaviour", """
CREATE TABLE draco_alerts (
    id TEXT PRIMARY KEY,
    rule TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    details TEXT NOT NULL,
    akey TEXT NOT NULL,
    first_at INTEGER NOT NULL,
    last_at INTEGER NOT NULL,
    count INTEGER NOT NULL DEFAULT 1,
    pid INTEGER,
    pid_start INTEGER,
    status TEXT NOT NULL DEFAULT 'open',
    acted_by TEXT,
    acted_at INTEGER
);
CREATE INDEX idx_alerts_key ON draco_alerts(akey);
CREATE INDEX idx_alerts_status ON draco_alerts(status, last_at);
CREATE TABLE draco_baseline (
    kind TEXT NOT NULL,
    item TEXT NOT NULL,
    digest TEXT NOT NULL,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    PRIMARY KEY (kind, item)
)
"""),
)

GENESIS = "0" * 64


def new_id(prefix: str = "") -> str:
    """A random id, short enough to read: «scan_3f9c…»."""
    return prefix + os.urandom(12).hex()


def seal_of(prev: str, at: int, kind: str, data: str) -> str:
    return hashlib.sha256((prev + "|" + str(at) + "|" + kind + "|" + data).encode("utf-8")).hexdigest()


def at_or_under(column: str, path: str) -> Tuple[str, tuple]:
    """The SQL condition, and its values, for that path and everything inside it.

    A range, not LIKE: LIKE cannot use the index on the path (it reads the whole table for
    every file that changed), takes «_» and «%» in a folder's name as wildcards and ignores case. «0» is the
    character right after «/»."""
    base = path.rstrip("/")
    return "(%s = ? OR (%s >= ? AND %s < ?))" % (column, column, column), (path, base + "/", base + "0")


class Store:
    def __init__(self, path: str, exclusive: bool = False):
        """exclusive: the service keeps the database to itself (locking_mode EXCLUSIVE). In WAL mode SQLite then
        keeps its index in the process' memory instead of mapping the shared -shm file, which another process
        can truncate under it: on node-02 (2-dic) a command-line pass run beside the service crashed it with
        SIGBUS. With the service running, the command line goes through the API instead."""
        if path != ":memory:":
            folder = os.path.dirname(os.path.abspath(path))
            os.makedirs(folder, mode=0o700, exist_ok=True)
        self.path = path
        self.lock = threading.RLock()
        self.db = sqlite3.connect(path, timeout=30, isolation_level=None, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        if exclusive:
            # Before WAL: once locking_mode is EXCLUSIVE, WAL keeps its index in heap memory, with no -shm file.
            self.db.execute("PRAGMA locking_mode = EXCLUSIVE")
        for p in ("journal_mode = WAL", "synchronous = NORMAL", "foreign_keys = ON", "temp_store = MEMORY", "cache_size = -64000"):
            self.db.execute("PRAGMA " + p)
        if exclusive:
            self.db.execute("BEGIN IMMEDIATE")  # takes the lock now, not at the first write
            self.db.execute("COMMIT")
        if path != ":memory:":
            os.chmod(path, 0o600)
        self.migrate()

    def migrate(self) -> list:
        """Applies the migrations not applied yet, each in one transaction. Returns their names."""
        done = []
        with self.lock:
            self.db.execute("CREATE TABLE IF NOT EXISTS draco_migrations (name TEXT PRIMARY KEY, applied_at INTEGER NOT NULL)")
            have = {r["name"] for r in self.db.execute("SELECT name FROM draco_migrations")}
            for name, sql in MIGRATIONS:
                if name in have:
                    continue
                self.db.execute("BEGIN IMMEDIATE")
                try:
                    for stmt in [s.strip() for s in sql.split(";") if s.strip()]:
                        self.db.execute(stmt)
                    self.db.execute("INSERT INTO draco_migrations (name, applied_at) VALUES (?, ?)", (name, int(time.time())))
                    self.db.execute("COMMIT")
                except Exception:
                    self.db.execute("ROLLBACK")
                    raise
                done.append(name)
        return done

    @contextlib.contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                yield self.db
                self.db.execute("COMMIT")
            except Exception:
                self.db.execute("ROLLBACK")
                raise

    def one(self, sql: str, args: tuple = ()) -> Optional[sqlite3.Row]:
        with self.lock:
            return self.db.execute(sql, args).fetchone()

    def all(self, sql: str, args: tuple = ()) -> list:
        with self.lock:
            return self.db.execute(sql, args).fetchall()

    def run(self, sql: str, args: tuple = ()) -> int:
        with self.lock:
            return self.db.execute(sql, args).rowcount

    # The sealed record: each entry carries the SHA-256 of the one before, as Guardia's (docs/adr/0004).

    def event(self, kind: str, data: dict, at: Optional[int] = None) -> int:
        at = int(time.time()) if at is None else at
        body = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        with self.lock:
            last = self.db.execute("SELECT seal FROM draco_events ORDER BY id DESC LIMIT 1").fetchone()
            prev = last["seal"] if last else GENESIS
            cur = self.db.execute(
                "INSERT INTO draco_events (at, kind, data, prev, seal) VALUES (?, ?, ?, ?, ?)",
                (at, kind, body, prev, seal_of(prev, at, kind, body)),
            )
            return int(cur.lastrowid)

    def verify_events(self) -> dict:
        """{"entries": n, "broken": id of the first entry that does not match its seal, or 0}."""
        prev = GENESIS
        n = 0
        for r in self.all("SELECT id, at, kind, data, prev, seal FROM draco_events ORDER BY id"):
            n += 1
            if r["prev"] != prev or seal_of(prev, r["at"], r["kind"], r["data"]) != r["seal"]:
                return {"entries": n, "broken": r["id"]}
            prev = r["seal"]
        return {"entries": n, "broken": 0}

    def close(self) -> None:
        with self.lock:
            self.db.close()
