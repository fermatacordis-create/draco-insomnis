"""The scan queue (docs/adr/0013, D2): CRITICAL, then HIGH, NORMAL and LOW, oldest first within each.

An engine that cannot be reached leaves the item queued and stops the run: nothing is recorded against a
file that was not scanned. A file that fails to scan is retried up to MAX_ATTEMPTS times.
"""
from __future__ import annotations

import time
from typing import Callable, Optional

from . import HIGH, LOW, NORMAL
from .inventory import EXECUTABLE, SCRIPT
from .providers import CLEAN, ERROR, INFECTED, SKIPPED, Provider
from .store import Store, at_or_under, new_id

MAX_ATTEMPTS = 3
#: Finished rows are kept this long, and looked for at most this often (seconds).
KEEP, TIDY = 30 * 86400, 3600
#: A file first seen this recently counts as recent for the rescan after new signatures.
RECENT = 7 * 86400


class Queue:
    def __init__(self, store: Store):
        self.store = store
        self._tidied: Optional[float] = None

    def enqueue(self, file_id: str, priority: int, now: Optional[int] = None, in_tx: bool = False) -> None:
        """Queues a file once: when it is already waiting, it keeps the more urgent of the two priorities."""
        now = int(time.time()) if now is None else now
        db = self.store.db
        with self.store.lock:
            row = db.execute("SELECT id, priority FROM draco_scan_queue WHERE file_id = ? AND status = 'queued'", (file_id,)).fetchone()
            if row is not None:
                if priority < row["priority"]:
                    db.execute("UPDATE draco_scan_queue SET priority = ? WHERE id = ?", (priority, row["id"]))
                return
            db.execute("INSERT INTO draco_scan_queue (id, file_id, priority, status, queued_at) VALUES (?, ?, ?, 'queued', ?)",
                       (new_id("q_"), file_id, priority, now))

    def waiting(self) -> int:
        r = self.store.one("SELECT COUNT(*) n FROM draco_scan_queue WHERE status = 'queued'")
        return int(r["n"]) if r else 0

    def next(self, prefix: str = "", max_priority: Optional[int] = None) -> Optional[dict]:
        """The most urgent queued file; with prefix, only one at that path or under it; with max_priority,
        only one at least that urgent (the real-time worker takes CRITICAL only)."""
        where, args = "", ()
        if prefix:
            inside, args = at_or_under("f.path", prefix)
            where = " AND " + inside
        if max_priority is not None:
            where += " AND q.priority <= ?"
            args += (max_priority,)
        r = self.store.one(
            "SELECT q.id qid, q.attempts, f.id fid, f.path, f.sha256 FROM draco_scan_queue q JOIN draco_files f ON f.id = q.file_id "
            "WHERE q.status = 'queued'" + where + " ORDER BY q.priority, q.queued_at, q.rowid LIMIT 1", args)
        return dict(r) if r else None

    def run(self, provider: Provider, limit: Optional[int] = None, deadline: Optional[float] = None,
            pause: float = 0.0, on_found: Optional[Callable[[dict], None]] = None, prefix: str = "",
            max_priority: Optional[int] = None, on_scanned: Optional[Callable[[str], None]] = None) -> dict:
        """Scans queued files until the queue is empty, limit files were scanned, or deadline (time.time())."""
        counts = {"scanned": 0, "clean": 0, "infected": 0, "skipped": 0, "errors": 0, "gone": 0}
        version = provider.version() or {}
        engine_version = (version.get("engine", "") + ("/" + version["signatures"] if version.get("signatures") else ""))
        while limit is None or counts["scanned"] < limit:
            if deadline is not None and time.time() > deadline:
                break
            item = self.next(prefix, max_priority)
            if item is None:
                break
            now = int(time.time())
            # Taken only if still queued: the real-time worker and the main loop never scan the same item twice.
            if self.store.run("UPDATE draco_scan_queue SET status = 'running', started_at = ? WHERE id = ? AND status = 'queued'", (now, item["qid"])) != 1:
                continue
            t0 = time.monotonic()
            res = provider.scan_file(item["path"])
            ms = int((time.monotonic() - t0) * 1000)
            if provider.unavailable(res):
                self.store.run("UPDATE draco_scan_queue SET status = 'queued', started_at = NULL WHERE id = ?", (item["qid"],))
                counts["error"] = res.detail
                break
            if res.status == SKIPPED and res.detail == "not a regular file":
                # Gone between the inventory and the scan.
                with self.store.tx() as db:
                    db.execute("UPDATE draco_scan_queue SET status = 'done', completed_at = ? WHERE id = ?", (now, item["qid"]))
                    db.execute("UPDATE draco_files SET deleted = 1 WHERE id = ?", (item["fid"],))
                counts["gone"] += 1
                continue
            if res.status == ERROR and item["attempts"] + 1 < MAX_ATTEMPTS:
                self.store.run("UPDATE draco_scan_queue SET status = 'queued', attempts = attempts + 1, started_at = NULL WHERE id = ?", (item["qid"],))
                counts["errors"] += 1
                continue
            with self.store.tx() as db:
                db.execute(
                    "INSERT INTO draco_scan_history (id, file_id, scanned_at, engine, engine_version, result, signature, detail, duration_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (new_id("h_"), item["fid"], now, provider.name, engine_version, res.status, res.signature or None, res.detail or None, ms))
                # The risk score is the risk engine's (D4, on_scanned); a signature is always 100.
                db.execute("UPDATE draco_files SET last_scan = ?, scan_result = ?, signature = ?, engine_version = ?, "
                           "risk_score = CASE WHEN ? = 'infected' THEN 100 ELSE risk_score END WHERE id = ?",
                           (now, res.status, res.signature or None, engine_version, res.status, item["fid"]))
                db.execute("UPDATE draco_scan_queue SET status = ?, completed_at = ?, attempts = attempts + 1 WHERE id = ?",
                           ("done" if res.status != ERROR else "failed", now, item["qid"]))
                found = None
                if res.status == INFECTED:
                    # With the result, not after it: a stop in between left an infected file that the record never mentioned.
                    found = {"fileId": item["fid"], "path": item["path"], "sha256": item["sha256"], "signature": res.signature, "engine": provider.name}
                    self.store.event("detection", found, now)
            counts["scanned"] += 1
            counts[{CLEAN: "clean", INFECTED: "infected", SKIPPED: "skipped"}.get(res.status, "errors")] += 1
            if found is not None and on_found is not None:
                on_found(found)
            if on_scanned is not None:
                on_scanned(item["fid"])  # D4: the risk score, after the detection is on record
            if pause:
                time.sleep(pause)
        self.tidy()
        return counts

    def tidy(self) -> None:
        """Removes the finished rows older than KEEP, once per TIDY. It reads every finished row, millions on a busy
        host, and the real-time worker comes through here for every file that changes."""
        now = time.monotonic()
        if self._tidied is None or now - self._tidied >= TIDY:
            self._tidied = now
            self.store.run("DELETE FROM draco_scan_queue WHERE status IN ('done', 'failed') AND completed_at < ?", (int(time.time()) - KEEP,))


def check_signatures(store: Store, queue: Queue, provider: Provider, now: Optional[int] = None) -> dict:
    """Records the engine's state. When its signatures changed since the last check, every known file is
    queued again by risk: programs and scripts first, then recent and never-scanned files, then the rest."""
    now = int(time.time()) if now is None else now
    health = provider.health()
    v = provider.version() if health == "healthy" else None
    prev = store.one("SELECT signatures_version FROM draco_engine_status WHERE engine = ?", (provider.name,))
    sigs = (v or {}).get("signatures", "")
    with store.tx() as db:
        db.execute(
            "INSERT INTO draco_engine_status (engine, engine_version, signatures_version, signatures_updated_at, last_health_check, health) VALUES (?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(engine) DO UPDATE SET engine_version = COALESCE(excluded.engine_version, engine_version), "
            "signatures_version = CASE WHEN excluded.signatures_version <> '' THEN excluded.signatures_version ELSE signatures_version END, "
            "signatures_updated_at = CASE WHEN excluded.signatures_updated_at > 0 THEN excluded.signatures_updated_at ELSE signatures_updated_at END, "
            "last_health_check = excluded.last_health_check, health = excluded.health",
            (provider.name, (v or {}).get("engine"), sigs, int((v or {}).get("date") or 0), now, health))
    changed = bool(prev and prev["signatures_version"] and sigs and prev["signatures_version"] != sigs)
    queued = 0
    if changed:
        risky = tuple(EXECUTABLE | SCRIPT)
        with store.tx() as db:
            rows = db.execute("SELECT id, path, first_seen, last_scan, priority FROM draco_files WHERE deleted = 0 AND scan_result IS NOT NULL").fetchall()
            for r in rows:
                if r["path"].lower().endswith(risky) or r["priority"] <= HIGH:
                    p = HIGH
                elif r["first_seen"] >= now - RECENT or r["last_scan"] is None:
                    p = NORMAL
                else:
                    p = LOW
                queue.enqueue(r["id"], p, now, in_tx=True)
                queued += 1
        store.event("signatures", {"engine": provider.name, "from": prev["signatures_version"], "to": sigs, "requeued": queued}, now)
    return {"health": health, "engine": (v or {}).get("engine", ""), "signatures": sigs, "changed": changed, "requeued": queued}
