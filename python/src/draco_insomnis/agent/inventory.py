"""The incremental inventory (docs/adr/0013, D2).

A file whose size, mtime and inode did not change since the last pass is not read at all. A changed one
is hashed; if its SHA-256 is the same, only its details are updated, otherwise it is queued for a scan.
Links are never followed, and excluded folders (node_modules, vendor, caches, snapshots) are not entered.
"""
from __future__ import annotations

import fnmatch
import hashlib
import os
import stat
import time
from typing import Iterable, Optional

from . import CRITICAL, HIGH, LOW, NORMAL
from .store import Store, new_id

DEFAULT_EXCLUDES = ("node_modules", "vendor", ".git", "__pycache__", ".cache", "cache", ".snapshots", "snapshots", "lost+found")
EXECUTABLE = {".exe", ".dll", ".so", ".bin", ".elf", ".msi", ".scr", ".com", ".apk", ".jar", ".dylib"}
SCRIPT = {".php", ".phtml", ".phar", ".pht", ".php5", ".php7", ".sh", ".bash", ".py", ".pl", ".rb", ".js", ".mjs",
          ".vbs", ".ps1", ".bat", ".cmd", ".hta", ".lua", ".cgi"}
DOCUMENT = {".pdf", ".doc", ".docx", ".docm", ".xls", ".xlsx", ".xlsm", ".ppt", ".pptx", ".pptm", ".rtf", ".odt",
            ".ods", ".zip", ".rar", ".7z", ".gz", ".tar", ".html", ".htm", ".svg", ".xml", ".eml"}
LOW_VALUE = {".jpg", ".jpeg", ".png", ".gif", ".webp", ".avif", ".mp4", ".mkv", ".mov", ".avi", ".mp3", ".flac",
             ".wav", ".ogg", ".iso", ".img", ".qcow2", ".vmdk", ".bak", ".sql"}
BATCH = 500


def sha256_file(path: str) -> Optional[str]:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
    except OSError:
        return None
    return h.hexdigest()


def under(path: str, folders: Iterable[str]) -> bool:
    for f in folders:
        f = f.rstrip("/")
        if f and (path == f or path.startswith(f + "/")):
            return True
    return False


def priority_of(path: str, mode: int, critical: Iterable[str] = ()) -> int:
    """CRITICAL in the configured folders (uploads, /tmp, web roots), HIGH for programs and scripts, NORMAL
    for documents and anything unknown, LOW for media and backups."""
    if under(path, critical):
        return CRITICAL
    ext = os.path.splitext(path)[1].lower()
    if ext in EXECUTABLE or ext in SCRIPT or mode & 0o111:
        return HIGH
    if ext in LOW_VALUE:
        return LOW
    return NORMAL


class Inventory:
    def __init__(self, store: Store, excludes: Iterable[str] = DEFAULT_EXCLUDES, critical: Iterable[str] = ()):
        self.store = store
        #: A folder name or pattern ("node_modules", "*cache*"), or an absolute path or pattern
        #: ("/home/me/backups", "/var/lib/docker/volumes/*mysql*").
        self.excludes = list(excludes)
        self.critical = [os.path.abspath(c) for c in critical]

    def sync(self, roots: Iterable[str], now: Optional[int] = None, queue=None) -> dict:
        """One pass over the roots. queue: a Queue to put new and changed files in (the agent always gives one)."""
        now = int(time.time()) if now is None else now
        counts = {"seen": 0, "new": 0, "changed": 0, "unchanged": 0, "touched": 0, "gone": 0, "hashed": 0, "unreadable": 0}
        for root in roots:
            root = os.path.abspath(root)
            if os.path.isfile(root) and not os.path.islink(root):
                self._one_root(root, [root], now, counts, queue)
                continue
            self._one_root(root, self._walk(root), now, counts, queue)
        return counts

    def _walk(self, root: str):
        for folder, dirs, files in os.walk(root, followlinks=False):
            dirs[:] = sorted(d for d in dirs if not self.excluded(os.path.join(folder, d)))
            for name in sorted(files):
                yield os.path.join(folder, name)

    def _one_root(self, root: str, paths, now: int, counts: dict, queue) -> None:
        like = root.rstrip("/") + "/%"
        known = {r["path"]: r for r in self.store.all(
            "SELECT id, path, sha256, size, mtime, inode, deleted FROM draco_files WHERE path = ? OR path LIKE ?", (root, like))}
        seen = set()
        pending = 0
        # One transaction per batch, holding the store's lock only while it is open, so the API can answer
        # between batches during a long first pass.
        lock = self.store.lock
        lock.acquire()
        self.store.db.execute("BEGIN IMMEDIATE")
        try:
            for path in paths:
                try:
                    st = os.lstat(path)
                except OSError:
                    continue
                if not stat.S_ISREG(st.st_mode):
                    continue
                counts["seen"] += 1
                seen.add(path)
                row = known.get(path)
                if row is not None and not row["deleted"] and row["size"] == st.st_size and row["mtime"] == st.st_mtime_ns and row["inode"] == st.st_ino:
                    counts["unchanged"] += 1
                    continue
                sha = sha256_file(path)
                counts["hashed"] += 1
                if sha is None:
                    counts["unreadable"] += 1
                    continue
                prio = priority_of(path, st.st_mode, self.critical)
                if row is None:
                    fid = new_id("file_")
                    self.store.db.execute(
                        "INSERT INTO draco_files (id, path, sha256, size, mtime, inode, first_seen, last_seen, priority, mode) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (fid, path, sha, st.st_size, st.st_mtime_ns, st.st_ino, now, now, prio, stat.S_IMODE(st.st_mode)))
                    counts["new"] += 1
                    if queue is not None:
                        queue.enqueue(fid, prio, now, in_tx=True)
                elif sha == row["sha256"] and not row["deleted"]:
                    self.store.db.execute("UPDATE draco_files SET size = ?, mtime = ?, inode = ?, last_seen = ?, mode = ? WHERE id = ?",
                                          (st.st_size, st.st_mtime_ns, st.st_ino, now, stat.S_IMODE(st.st_mode), row["id"]))
                    counts["touched"] += 1
                else:
                    self.store.db.execute(
                        "UPDATE draco_files SET sha256 = ?, size = ?, mtime = ?, inode = ?, last_seen = ?, priority = ?, deleted = 0, scan_result = NULL, signature = NULL, mode = ?, risk_factors = NULL WHERE id = ?",
                        (sha, st.st_size, st.st_mtime_ns, st.st_ino, now, prio, stat.S_IMODE(st.st_mode), row["id"]))
                    counts["changed"] += 1
                    if queue is not None:
                        queue.enqueue(row["id"], prio, now, in_tx=True)
                pending += 1
                if pending >= BATCH:
                    self.store.db.execute("COMMIT")
                    lock.release()
                    lock.acquire()
                    self.store.db.execute("BEGIN IMMEDIATE")
                    pending = 0
            self.store.db.execute("UPDATE draco_files SET last_seen = ? WHERE (path = ? OR path LIKE ?) AND deleted = 0", (now, root, like))
            gone = [r["id"] for p, r in known.items() if p not in seen and not r["deleted"]]
            for fid in gone:
                self.store.db.execute("UPDATE draco_files SET deleted = 1 WHERE id = ?", (fid,))
                self.store.db.execute("DELETE FROM draco_scan_queue WHERE file_id = ? AND status = 'queued'", (fid,))
            counts["gone"] += len(gone)
            self.store.db.execute("COMMIT")
        except Exception:
            self.store.db.execute("ROLLBACK")
            raise
        finally:
            lock.release()

    def excluded(self, folder: str) -> bool:
        name = os.path.basename(folder)
        for e in self.excludes:
            if e.startswith("/"):
                if fnmatch.fnmatchcase(folder, e.rstrip("/")):
                    return True
            elif fnmatch.fnmatchcase(name, e):
                return True
        return False

    def path_excluded(self, path: str) -> bool:
        """True when the file or any folder above it is excluded (real time gets single paths, not a walk)."""
        p = os.path.dirname(os.path.abspath(path))
        while p and p != "/":
            if self.excluded(p):
                return True
            p = os.path.dirname(p)
        return False

    def changed(self, limit: int = 1000) -> list:
        """The files waiting for a scan, in the order they will be scanned."""
        return [r["path"] for r in self.store.all(
            "SELECT f.path FROM draco_scan_queue q JOIN draco_files f ON f.id = q.file_id WHERE q.status = 'queued' ORDER BY q.priority, q.queued_at LIMIT ?",
            (limit,))]
