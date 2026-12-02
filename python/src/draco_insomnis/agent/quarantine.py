"""Quarantine (docs/adr/0013): isolate, restore, purge. Never automatic unless switched on (it is off).

A file is moved to a folder only root can read (0700), renamed to its id and left read-only (0400); its
path, owner, mode and SHA-256 are kept, so restoring puts it back exactly as it was. Purging deletes it for
good and needs the item's own id typed again as confirmation. Every step is a sealed event.
"""
from __future__ import annotations

import os
import shutil
import stat
import time
from typing import Optional

from .inventory import sha256_file
from .store import Store, new_id

OK = "ok"
MISSING = "missing"
CHANGED = "changed_since_scan"
NOT_REGULAR = "not_a_regular_file"
PATH_TAKEN = "path_taken"
ALREADY = "already_done"
CONFIRM = "confirmation_required"


class QuarantineError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


class Quarantine:
    def __init__(self, store: Store, folder: str):
        self.store = store
        self.folder = os.path.abspath(folder)
        os.makedirs(self.folder, mode=0o700, exist_ok=True)
        os.chmod(self.folder, 0o700)

    def isolate(self, file_id: str, by: str, reason: str = "") -> dict:
        f = self.store.one("SELECT id, path, sha256, signature FROM draco_files WHERE id = ? AND deleted = 0", (file_id,))
        if f is None:
            raise QuarantineError(MISSING, "That file is not in the inventory, or is gone.")
        path = f["path"]
        try:
            st = os.lstat(path)
        except OSError:
            raise QuarantineError(MISSING, "The file is no longer there.")
        if not stat.S_ISREG(st.st_mode):
            raise QuarantineError(NOT_REGULAR, "Only regular files are moved; links and folders are not.")
        sha = sha256_file(path)
        if sha != f["sha256"]:
            raise QuarantineError(CHANGED, "The file changed since it was listed; scan it again first.")
        qid = new_id("qr_")
        dest = os.path.join(self.folder, qid)
        shutil.move(path, dest)
        os.chmod(dest, 0o400)
        now = int(time.time())
        with self.store.tx() as db:
            db.execute(
                "INSERT INTO draco_quarantine (id, file_id, original_path, quarantine_path, sha256, size, mode, uid, gid, detected_signature, reason, quarantined_at, quarantined_by) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (qid, file_id, path, dest, sha, st.st_size, stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid, f["signature"], reason[:200], now, by[:100]))
            db.execute("UPDATE draco_files SET deleted = 1, scan_result = 'quarantined' WHERE id = ?", (file_id,))
            db.execute("DELETE FROM draco_scan_queue WHERE file_id = ? AND status = 'queued'", (file_id,))
        self.store.event("quarantine", {"id": qid, "fileId": file_id, "path": path, "sha256": sha, "signature": f["signature"], "by": by, "reason": reason[:200]}, now)
        return self.get(qid)

    def restore(self, qid: str, by: str) -> dict:
        q = self._active(qid)
        if os.path.lexists(q["original_path"]):
            raise QuarantineError(PATH_TAKEN, "Something else is at the original path now; move it away first.")
        os.makedirs(os.path.dirname(q["original_path"]), exist_ok=True)
        os.chmod(q["quarantine_path"], 0o600)
        shutil.move(q["quarantine_path"], q["original_path"])
        os.chmod(q["original_path"], q["mode"])
        if os.geteuid() == 0:
            os.chown(q["original_path"], q["uid"], q["gid"])
        st = os.lstat(q["original_path"])
        now = int(time.time())
        with self.store.tx() as db:
            db.execute("UPDATE draco_quarantine SET restored = 1, restored_at = ?, restored_by = ? WHERE id = ?", (now, by[:100], qid))
            if q["file_id"]:
                # The same content is back (its SHA-256 was checked when it left): what the engine said about it
                # still holds, so an infected file restored by a person is still shown as a threat.
                result = "infected" if q["detected_signature"] else None
                db.execute("UPDATE draco_files SET deleted = 0, scan_result = ?, signature = ?, size = ?, mtime = ?, inode = ? WHERE id = ?",
                           (result, q["detected_signature"], st.st_size, st.st_mtime_ns, st.st_ino, q["file_id"]))
                if result is None:
                    prio = db.execute("SELECT priority FROM draco_files WHERE id = ?", (q["file_id"],)).fetchone()
                    db.execute("INSERT INTO draco_scan_queue (id, file_id, priority, status, queued_at) VALUES (?, ?, ?, 'queued', ?)",
                               (new_id("q_"), q["file_id"], prio["priority"] if prio else 2, now))
        self.store.event("restore", {"id": qid, "path": q["original_path"], "sha256": q["sha256"], "by": by}, now)
        return self.get(qid)

    def purge(self, qid: str, by: str, confirm: str) -> dict:
        q = self._active(qid)
        if confirm != qid:
            raise QuarantineError(CONFIRM, "To delete it for good, send the item's id again as «confirm».")
        try:
            os.chmod(q["quarantine_path"], 0o600)
            os.unlink(q["quarantine_path"])
        except FileNotFoundError:
            pass
        now = int(time.time())
        self.store.run("UPDATE draco_quarantine SET deleted_at = ?, deleted_by = ? WHERE id = ?", (now, by[:100], qid))
        self.store.event("purge", {"id": qid, "path": q["original_path"], "sha256": q["sha256"], "by": by}, now)
        return self.get(qid)

    def get(self, qid: str) -> Optional[dict]:
        r = self.store.one("SELECT * FROM draco_quarantine WHERE id = ?", (qid,))
        return as_item(r) if r else None

    def list(self, active_only: bool = True) -> list:
        where = "WHERE restored = 0 AND deleted_at IS NULL" if active_only else ""
        return [as_item(r) for r in self.store.all("SELECT * FROM draco_quarantine " + where + " ORDER BY quarantined_at DESC")]

    def _active(self, qid: str):
        q = self.store.one("SELECT * FROM draco_quarantine WHERE id = ?", (qid,))
        if q is None:
            raise QuarantineError(MISSING, "No such item in quarantine.")
        if q["restored"] or q["deleted_at"]:
            raise QuarantineError(ALREADY, "That item was already restored or deleted.")
        return q


def as_item(r) -> dict:
    state = "deleted" if r["deleted_at"] else ("restored" if r["restored"] else "quarantined")
    return {"id": r["id"], "fileId": r["file_id"], "originalPath": r["original_path"], "sha256": r["sha256"], "size": r["size"],
            "signature": r["detected_signature"], "reason": r["reason"], "state": state, "quarantinedAt": r["quarantined_at"],
            "quarantinedBy": r["quarantined_by"], "restoredAt": r["restored_at"], "deletedAt": r["deleted_at"]}
