"""The agent itself (docs/adr/0013): configuration, one scan cycle, the API's operations, the dashboard."""
from __future__ import annotations

import base64
import io
import json
import os
import stat
import threading
import time
from typing import Optional

from . import CRITICAL, PRIORITY_NAMES
from .inventory import DEFAULT_EXCLUDES, Inventory, under
from .providers import ClamAvProvider, INFECTED, Provider
from .quarantine import Quarantine
from .queue import Queue, check_signatures
from .risk import HIGH_AT, MEDIUM_AT, PackageIndex, assess, kind_of, level, sample_stats
from .store import Store, new_id

DEFAULTS = {
    #: Folders the agent lists and scans. Nothing is scanned until at least one is set.
    "roots": [],
    #: Folders whose new or changed files go first (uploads, /tmp, web roots).
    "critical": [],
    "exclude": list(DEFAULT_EXCLUDES),
    "db": "/var/lib/draco/agent.db",
    "quarantine": "/var/lib/draco/quarantine",
    "socket": "/run/draco/agent.sock",
    #: "127.0.0.1:8765" to listen on TCP too (local only); "" for the unix socket alone.
    "listen": "",
    "token_file": "/etc/draco/agent.token",
    #: "" finds clamd where the packages put it.
    "clamd": "",
    "clamd_timeout": 30,
    "max_mb": 25,
    #: Minutes between full passes of the inventory, and between checks of the signatures.
    "interval_minutes": 360,
    "signature_check_minutes": 10,
    #: Seconds to wait between two scanned files (0 = as fast as clamd answers).
    "pause": 0.0,
    #: docs/adr/0013: off by default; a detection is recorded and shown, quarantine is a person's action.
    "auto_quarantine": False,
    #: Bytes of a stream scan sent through the API, at most.
    "max_stream_bytes": 25 * 1024 * 1024,
    #: D3: files written under the watched folders go to the CRITICAL queue at once.
    "realtime": True,
    #: Watched folders; [] = every root. fanotify watches whole mounts and keeps only these paths.
    "realtime_paths": [],
    #: "auto" (fanotify, else inotify), "fanotify", "inotify" or "off".
    "realtime_backend": "auto",
    #: Real-time files taken per minute, at most; beyond that they wait for the next pass (a flood of writes
    #: must not keep clamd busy).
    "realtime_max_per_minute": 1200,
    #: D4: where dpkg keeps each package's MD5 sums; a file that still matches its package lowers its risk.
    "dpkg_info": "/var/lib/dpkg/info",
    #: D4: files scored per pass that were listed before the risk engine existed (reads 64 KB of each script).
    "rescore_per_pass": 5000,
}


def load_config(path: Optional[str]) -> dict:
    cfg = dict(DEFAULTS)
    if path and os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        unknown = sorted(set(data) - set(DEFAULTS))
        if unknown:
            raise ValueError("unknown settings in %s: %s" % (path, ", ".join(unknown)))
        cfg.update(data)
    cfg["roots"] = [os.path.abspath(r) for r in cfg["roots"]]
    cfg["critical"] = [os.path.abspath(r) for r in cfg["critical"]]
    cfg["realtime_paths"] = [os.path.abspath(r) for r in cfg["realtime_paths"]]
    return cfg


def iso(t) -> Optional[str]:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(t))) if t else None


class Agent:
    def __init__(self, cfg: dict, provider: Optional[Provider] = None, exclusive: bool = False):
        self.cfg = cfg
        self.store = Store(cfg["db"], exclusive)
        self.inventory = Inventory(self.store, cfg["exclude"], cfg["critical"])
        self.queue = Queue(self.store)
        self.quarantine = Quarantine(self.store, cfg["quarantine"])
        self.provider = provider or ClamAvProvider(cfg["clamd"], cfg["clamd_timeout"], cfg["max_mb"])
        self.packages = PackageIndex(cfg["dpkg_info"])
        self._baseline_at: Optional[int] = None  # when the first inventory began (D4: «new» means after it)
        self.watcher = None
        self._rt_pending: set = set()
        self._rt_lock = threading.Lock()
        self._rt_wake = threading.Event()
        self._rt_stop = threading.Event()
        self._rt_thread: Optional[threading.Thread] = None
        self._rt_window = (0.0, 0)  # minute started, files taken in it
        self.rt_stats = {"queued": 0, "scanned": 0, "deferred": 0, "found": 0}

    # ---- real time (D3)

    def start_realtime(self) -> str:
        """Starts the watcher and the worker that scans what it reports. Returns the backend, or "off"."""
        from .realtime import Watcher
        if not self.cfg["realtime"] or self.cfg["realtime_backend"] == "off" or self.watcher is not None:
            return self.watcher.backend if self.watcher else "off"
        paths = self.cfg["realtime_paths"] or self.cfg["roots"]
        # inotify needs one watch per folder: there, only the critical folders (and the explicit ones).
        inotify_paths = self.cfg["realtime_paths"] or self.cfg["critical"] or paths
        w = Watcher(paths, self._realtime_path, lambda p: self.inventory.excluded(p) or self.inventory.path_excluded(p),
                    self.cfg["realtime_backend"], inotify_paths)
        backend = w.start()
        self.watcher = w
        self.store.event("realtime", {"backend": backend, "paths": paths if backend == "fanotify" else inotify_paths, "error": w.error or None})
        if backend != "off":
            self._rt_thread = threading.Thread(target=self._realtime_worker, name="draco-realtime-worker", daemon=True)
            self._rt_thread.start()
        return backend

    def stop_realtime(self) -> None:
        self._rt_stop.set()
        self._rt_wake.set()
        if self.watcher is not None:
            self.watcher.stop()
        if self._rt_thread is not None:
            self._rt_thread.join(timeout=10)

    def _realtime_path(self, path: str) -> None:
        with self._rt_lock:
            self._rt_pending.add(path)
        self._rt_wake.set()

    def flush_realtime(self) -> int:
        """Lists and queues (CRITICAL) the files the watcher reported. Returns how many were queued."""
        with self._rt_lock:
            paths, self._rt_pending = self._rt_pending, set()
        start, taken = self._rt_window
        now = time.time()
        if now - start >= 60:
            start, taken = now, 0
        n = 0
        for p in sorted(paths):
            if taken >= self.cfg["realtime_max_per_minute"]:
                self.rt_stats["deferred"] += 1
                continue
            self.inventory.sync([p], queue=self.queue)
            r = self.store.one("SELECT f.id FROM draco_files f JOIN draco_scan_queue q ON q.file_id = f.id AND q.status = 'queued' WHERE f.path = ?", (p,))
            if r is not None:
                self.queue.enqueue(r["id"], CRITICAL)
                n += 1
                taken += 1
        self._rt_window = (start, taken)
        self.rt_stats["queued"] += n
        return n

    def _realtime_worker(self) -> None:
        while not self._rt_stop.is_set():
            self._rt_wake.wait(2)
            self._rt_wake.clear()
            try:
                self.flush_realtime()
                out = self.queue.run(self.provider, max_priority=CRITICAL, on_found=self._found, on_scanned=self._scored)
                self.rt_stats["scanned"] += out["scanned"]
                self.rt_stats["found"] += out["infected"]
            except Exception as e:  # noqa: BLE001 - recorded; the watcher keeps going
                self.store.event("realtime_error", {"error": "%s: %s" % (type(e).__name__, str(e)[:200])})

    # ---- risk (D4)

    def score(self, file_id: str) -> Optional[tuple]:
        """Scores one file and stores it. A file that becomes high risk without a signature is an event."""
        r = self.store.one("SELECT id, path, mode, first_seen, scan_result, signature, sha256, entropy, encoded_run, risk_score, risk_factors "
                           "FROM draco_files WHERE id = ? AND deleted = 0", (file_id,))
        if r is None:
            return None
        f = dict(r)
        if not f["mode"]:
            try:
                f["mode"] = stat.S_IMODE(os.lstat(f["path"]).st_mode)
            except OSError:
                return None
        if (f["entropy"] is None or f["encoded_run"] is None) and kind_of(f["path"], f["mode"]) == "script":
            got = sample_stats(f["path"])
            if got is not None:
                f["entropy"], f["encoded_run"] = got
        packaged = f["path"] in self.packages.sums() and self.packages.matches(f["path"])
        copies = (self.store.one("SELECT COUNT(*) n FROM draco_files WHERE sha256 = ? AND deleted = 0", (f["sha256"],)) or {"n": 1})["n"]
        if self._baseline_at is None:
            b = self.store.one("SELECT MIN(first_seen) n FROM draco_files")
            self._baseline_at = b["n"] if b and b["n"] else None
        score, factors = assess(f, critical=self.cfg["critical"], packaged=packaged, copies=copies, baseline_at=self._baseline_at)
        self.store.run("UPDATE draco_files SET risk_score = ?, risk_factors = ?, entropy = ?, encoded_run = ?, mode = ? WHERE id = ?",
                       (score, json.dumps(factors), f["entropy"], f["encoded_run"], f["mode"], file_id))
        was_high = r["risk_factors"] is not None and (r["risk_score"] or 0) >= HIGH_AT
        if score >= HIGH_AT and f["scan_result"] != "infected" and not was_high:
            self.store.event("risk_high", {"fileId": file_id, "path": f["path"], "sha256": f["sha256"], "score": score, "factors": factors})
        return score, factors

    def rescore_pending(self, limit: Optional[int] = None) -> int:
        """Scores files listed before the risk engine existed, a batch at a time."""
        n = 0
        for r in self.store.all("SELECT id FROM draco_files WHERE deleted = 0 AND scan_result IS NOT NULL AND risk_factors IS NULL LIMIT ?",
                                (limit or self.cfg["rescore_per_pass"],)):
            n += 1 if self.score(r["id"]) is not None else 0
        return n

    def top_risk(self, limit: int = 20) -> list:
        out = []
        for r in self.store.all("SELECT id, path, risk_score, risk_factors, scan_result, signature, last_scan FROM draco_files "
                                "WHERE deleted = 0 AND risk_score >= ? ORDER BY risk_score DESC, last_scan DESC LIMIT ?", (MEDIUM_AT, limit)):
            out.append({"fileId": r["id"], "path": r["path"], "score": r["risk_score"], "level": level(r["risk_score"]),
                        "factors": json.loads(r["risk_factors"] or "[]"), "result": r["scan_result"], "lastScan": iso(r["last_scan"])})
        return out

    def _scored(self, file_id: str) -> None:
        try:
            self.score(file_id)
        except Exception as e:  # noqa: BLE001 - a score that fails never stops a scan
            self.store.event("risk_error", {"fileId": file_id, "error": "%s: %s" % (type(e).__name__, str(e)[:200])})

    # ---- cycles

    def _found(self, f: dict) -> None:
        if self.cfg["auto_quarantine"]:
            try:
                self.quarantine.isolate(f["fileId"], "auto", "automatic quarantine: " + f["signature"])
            except Exception as e:  # noqa: BLE001 - recorded, never fatal for the cycle
                self.store.event("auto_quarantine_failed", {"fileId": f["fileId"], "error": str(e)})

    def cycle(self, deadline: Optional[float] = None) -> dict:
        """Signatures, one pass of the inventory over every root, then the queue."""
        t0 = time.monotonic()
        sig = check_signatures(self.store, self.queue, self.provider)
        inv = self.inventory.sync(self.cfg["roots"], queue=self.queue)
        run = self.queue.run(self.provider, deadline=deadline, pause=self.cfg["pause"], on_found=self._found, on_scanned=self._scored)
        rescored = self.rescore_pending() if not run.get("error") else 0
        out = {"signatures": sig, "inventory": inv, "scan": run, "rescored": rescored, "seconds": round(time.monotonic() - t0, 3)}
        self.store.event("cycle", {"inventory": inv, "scan": run, "seconds": out["seconds"]})
        return out

    # ---- API operations

    def inside_roots(self, path: str) -> bool:
        return under(os.path.abspath(path), self.cfg["roots"])

    def create_scan(self, target: str, mode: str, content: Optional[str] = None, filename: str = "") -> dict:
        sid = new_id("scan_")
        now = int(time.time())
        if mode == "stream":
            data = base64.b64decode(content or "", validate=True)
            res = self.provider.scan_stream(io.BytesIO(data), len(data))
            if self.provider.unavailable(res):
                raise EngineUnavailable(res.detail)
            self.store.run("INSERT INTO draco_scans (id, target, mode, status, created_at, finished_at, result, signature, counts) VALUES (?, ?, 'stream', 'completed', ?, ?, ?, ?, ?)",
                           (sid, (filename or "stream")[:200], now, now, res.status, res.signature or None, json.dumps({"bytes": len(data)})))
            if res.status == INFECTED:
                self.store.event("detection", {"scanId": sid, "stream": (filename or "stream")[:200], "signature": res.signature, "engine": self.provider.name}, now)
            return self.scan(sid)
        self.store.run("INSERT INTO draco_scans (id, target, mode, status, created_at) VALUES (?, ?, ?, 'queued', ?)", (sid, os.path.abspath(target), mode, now))
        return self.scan(sid)

    def process_scans(self) -> int:
        """Runs the scans asked through the API, oldest first. Returns how many finished."""
        n = 0
        for s in self.store.all("SELECT id, target FROM draco_scans WHERE status = 'queued' ORDER BY created_at"):
            self.store.run("UPDATE draco_scans SET status = 'running' WHERE id = ?", (s["id"],))
            inv = self.inventory.sync([s["target"]], queue=self.queue)
            run = self.queue.run(self.provider, prefix=s["target"], on_found=self._found, on_scanned=self._scored)
            if run.get("error"):
                self.store.run("UPDATE draco_scans SET status = 'failed', finished_at = ?, error = ? WHERE id = ?", (int(time.time()), run["error"], s["id"]))
                continue
            like = s["target"].rstrip("/") + "/%"
            hit = self.store.one("SELECT signature FROM draco_files WHERE (path = ? OR path LIKE ?) AND deleted = 0 AND scan_result = 'infected' LIMIT 1", (s["target"], like))
            self.store.run("UPDATE draco_scans SET status = 'completed', finished_at = ?, result = ?, signature = ?, counts = ? WHERE id = ?",
                           (int(time.time()), "infected" if hit else "clean", hit["signature"] if hit else None, json.dumps({"inventory": inv, "scan": run}), s["id"]))
            n += 1
        return n

    def scan(self, sid: str) -> Optional[dict]:
        r = self.store.one("SELECT * FROM draco_scans WHERE id = ?", (sid,))
        if r is None:
            return None
        out = {"scanId": r["id"], "target": r["target"], "mode": r["mode"], "status": r["status"], "createdAt": iso(r["created_at"])}
        if r["finished_at"]:
            out["finishedAt"] = iso(r["finished_at"])
        if r["result"]:
            out["result"] = r["result"]
        if r["signature"]:
            out["signature"] = r["signature"]
        if r["counts"]:
            out["counts"] = json.loads(r["counts"])
        if r["error"]:
            out["error"] = r["error"]
        return out

    def file(self, file_id: str) -> Optional[dict]:
        r = self.store.one("SELECT * FROM draco_files WHERE id = ?", (file_id,))
        if r is None:
            return None
        return {"id": r["id"], "path": r["path"], "sha256": r["sha256"], "size": r["size"], "mtime": r["mtime"],
                "firstSeen": iso(r["first_seen"]), "lastSeen": iso(r["last_seen"]), "lastScan": iso(r["last_scan"]),
                "result": r["scan_result"], "signature": r["signature"], "priority": PRIORITY_NAMES.get(r["priority"], "normal"),
                "riskScore": r["risk_score"], "deleted": bool(r["deleted"])}

    def register(self, path: str) -> Optional[dict]:
        self.inventory.sync([path], queue=self.queue)
        r = self.store.one("SELECT id FROM draco_files WHERE path = ?", (os.path.abspath(path),))
        return self.file(r["id"]) if r else None

    def risk(self, file_id: str) -> Optional[dict]:
        """D4: scored now, from what the file is, where it is, how new it is and what the engine said."""
        if self.file(file_id) is None:
            return None
        got = self.score(file_id)
        if got is None:
            r = self.store.one("SELECT risk_score, risk_factors FROM draco_files WHERE id = ?", (file_id,))
            got = (r["risk_score"] or 0, json.loads(r["risk_factors"] or "[]"))
        score, factors = got
        return {"fileId": file_id, "score": score, "level": level(score), "factors": factors}

    def engine_status(self) -> dict:
        r = self.store.one("SELECT * FROM draco_engine_status WHERE engine = ?", (self.provider.name,))
        health = self.provider.health()
        out = {"engine": self.provider.name, "health": health, "version": r["engine_version"] if r else None,
               "signatures": r["signatures_version"] if r else None, "updatedAt": iso(r["signatures_updated_at"]) if r else None,
               "lastHealthCheck": iso(int(time.time()))}
        if r and r["signatures_updated_at"]:
            out["signaturesAgeDays"] = int((time.time() - r["signatures_updated_at"]) // 86400)
        return out

    def summary(self) -> dict:
        one = lambda sql, a=(): (self.store.one(sql, a) or {"n": 0})["n"]  # noqa: E731
        eng = self.engine_status()
        return {
            "engineStatus": "healthy" if eng["health"] == "healthy" else "degraded",
            "engine": eng["engine"],
            "engineVersion": eng["version"],
            "signatures": eng["signatures"],
            "signaturesUpdatedAt": eng["updatedAt"],
            "filesTracked": one("SELECT COUNT(*) n FROM draco_files WHERE deleted = 0"),
            "queuedScans": one("SELECT COUNT(*) n FROM draco_scan_queue WHERE status = 'queued'"),
            "threatsDetected": one("SELECT COUNT(*) n FROM draco_files WHERE deleted = 0 AND scan_result = 'infected'"),
            # D4: high risk without a signature (a person decides).
            "highRisk": one("SELECT COUNT(*) n FROM draco_files WHERE deleted = 0 AND risk_score >= ? AND COALESCE(scan_result, '') <> 'infected'", (HIGH_AT,)),
            "quarantineItems": one("SELECT COUNT(*) n FROM draco_quarantine WHERE restored = 0 AND deleted_at IS NULL"),
            "lastScan": iso(one("SELECT MAX(last_scan) n FROM draco_files")),
            "realtime": bool(self.watcher and self.watcher.backend != "off"),
            "realtimeBackend": self.watcher.backend if self.watcher else "off",
            "realtimeStats": dict(self.rt_stats, events=self.watcher.stats["events"] if self.watcher else 0,
                                  overflows=self.watcher.stats["overflows"] if self.watcher else 0),
            "autoQuarantine": bool(self.cfg["auto_quarantine"]),
        }


class EngineUnavailable(Exception):
    pass


__all__ = ["Agent", "DEFAULTS", "EngineUnavailable", "load_config", "CRITICAL"]
