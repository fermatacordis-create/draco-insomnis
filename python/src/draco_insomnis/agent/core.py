"""The agent itself (docs/adr/0013): configuration, one scan cycle, the API's operations, the dashboard."""
from __future__ import annotations

import base64
import io
import json
import os
import re
import signal
import stat
import threading
import time
from typing import Optional, Tuple

from . import CRITICAL, PRIORITY_NAMES
from .inventory import DEFAULT_EXCLUDES, Inventory, under
from .providers import ClamAvProvider, INFECTED, Provider
from .quarantine import Quarantine
from .queue import Queue, check_signatures
from .behaviour import PERSISTENCE, ExecWatcher, Recent, diff, listeners, persistence_snapshot, read_proc
from .risk import HIGH_AT, MEDIUM_AT, PackageIndex, assess, kind_of, level, sample_stats
from .rules import dedupe_key, on_exec, on_listener, on_persistence
from .store import Store, at_or_under, new_id
from .hub import HubReporter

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
    #: D5/D6: programs that start, persistence and listening ports, checked by rules that only alert.
    "behaviour": True,
    #: Seconds between two looks at persistence (cron, systemd, SSH keys…) and listening ports.
    "behaviour_interval": 60,
    #: "auto" (the kernel's process connector, else polling /proc), "netlink", "poll" or "off".
    "exec_backend": "auto",
    #: Users web servers and PHP run as: a shell they start is a finding.
    "web_users": ["www-data", "nginx", "apache", "http"],
    #: Regular expressions of command lines a web app may start on its own (besides mail, image tools,
    #: Laravel's artisan and Composer, which are known already).
    "behaviour_allow": [],
    #: D7: a read-only summary for a dashboard (the MiniPC console), rewritten every minute. Counts, states
    #: and the titles of open alerts only: no paths, no command lines. "" = not written. Its folder holds
    #: nothing else: a dashboard mounts the folder (a file mount would keep the old inode after each atomic
    #: rename), and it must not be /run/draco, whose agent.sock a read-only mount would still let it connect to.
    "summary_file": "/run/draco-public/summary.json",
    #: D8: an optional summary for the OPNV Hub (off by default; see agent/hub.py for what is sent and what never is).
    "hub_report": False,
    #: The Hub's base address, https only, e.g. "https://hub.example.com"; the agent posts to /api/v1/fleet/heartbeat.
    "hub_url": "",
    #: This machine's site id in the Hub's fleet keys.
    "hub_site_id": "",
    #: The site's Bearer key, in a file nobody but root can read (chmod 600).
    "hub_key_file": "/etc/draco/hub.key",
    "hub_interval_minutes": 15,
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
        # D8: checked first, so a wrong address or a missing site id stops the service with a clear message.
        self.hub = HubReporter(self)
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
        # D5/D6
        self._allow = [re.compile(p) for p in cfg["behaviour_allow"]]
        self.exec_watcher = None
        self._recent = Recent()
        self._last_upload: Optional[int] = None
        self._bh_stop = threading.Event()
        self._bh_thread: Optional[threading.Thread] = None
        self.persistence_spec = PERSISTENCE
        self.proc_root = "/proc"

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
        if under(path, self.cfg["critical"]):
            self._last_upload = int(time.time())  # D6: persistence right after a web upload weighs more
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

    # ---- behaviour (D5/D6): the only response is an alert

    def raise_alert(self, a: dict, pid: Optional[int] = None, pid_start: Optional[int] = None) -> Tuple[str, bool]:
        """Records an alert, or counts it again when the same one was seen in the last day. (id, new)."""
        now = int(time.time())
        key = dedupe_key(a)
        r = self.store.one("SELECT id FROM draco_alerts WHERE akey = ? AND last_at > ? ORDER BY last_at DESC LIMIT 1", (key, now - 86400))
        if r is not None:
            self.store.run("UPDATE draco_alerts SET count = count + 1, last_at = ?, pid = COALESCE(?, pid), pid_start = COALESCE(?, pid_start) WHERE id = ?",
                           (now, pid, pid_start, r["id"]))
            return r["id"], False
        aid = new_id("al_")
        self.store.run("INSERT INTO draco_alerts (id, rule, severity, title, details, akey, first_at, last_at, pid, pid_start) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                       (aid, a["rule"], a["severity"], a["title"][:200], json.dumps(a["details"]), key, now, now, pid, pid_start))
        self.store.event("alert", {"id": aid, "rule": a["rule"], "severity": a["severity"], "title": a["title"], "details": a["details"]}, now)
        return aid, True

    def _on_exec(self, ev: dict) -> None:
        try:
            for a in on_exec(ev, self._recent.list(ev["at"]), self.cfg["web_users"], self._allow):
                self.raise_alert(a, ev.get("pid"), ev.get("start"))
            self._recent.add({k: ev.get(k) for k in ("pid", "ppid", "exe", "cmdline", "at")})
        except Exception as e:  # noqa: BLE001 - an event that cannot be read never stops the watcher
            self.store.event("behaviour_error", {"error": "%s: %s" % (type(e).__name__, str(e)[:200])})

    def behaviour_check(self, now: Optional[int] = None) -> dict:
        """Persistence and listening ports against the stored baseline. The first look is the baseline."""
        now = int(time.time()) if now is None else now
        items = dict(persistence_snapshot(self.persistence_spec))
        for (proto, port), proc in listeners(self.proc_root).items():
            items[("listener", "%s/%d" % (proto, port))] = proc or "?"
        before = {(r["kind"], r["item"]): r["digest"] for r in self.store.all("SELECT kind, item, digest FROM draco_baseline")}
        first = not before
        changes = [] if first else diff(before, items, now)
        with self.store.tx() as db:
            for (kind, item), digest in items.items():
                db.execute("INSERT INTO draco_baseline (kind, item, digest, first_seen, last_seen) VALUES (?, ?, ?, ?, ?) "
                           "ON CONFLICT(kind, item) DO UPDATE SET digest = excluded.digest, last_seen = excluded.last_seen", (kind, item, digest, now, now))
            for key in set(before) - set(items):
                db.execute("DELETE FROM draco_baseline WHERE kind = ? AND item = ?", key)
        raised = 0
        for c in changes:
            if c["kind"] == "listener":
                if c["what"] != "new":
                    continue
                proto, port = c["path"].split("/", 1)
                alerts = on_listener(int(port), proto, items[("listener", c["path"])])
            else:
                alerts = on_persistence(c, self._last_upload)
            for a in alerts:
                raised += 1 if self.raise_alert(a)[1] else 0
        if first:
            self.store.event("behaviour_baseline", {"items": len(items)}, now)
        return {"baseline": first, "items": len(items), "changes": len(changes), "alerts": raised}

    def start_behaviour(self) -> str:
        if not self.cfg["behaviour"] or self.exec_watcher is not None:
            return self.exec_watcher.backend if self.exec_watcher else "off"
        w = ExecWatcher(self._on_exec, self.cfg["exec_backend"])
        backend = w.start() if self.cfg["exec_backend"] != "off" else "off"
        self.exec_watcher = w
        self.store.event("behaviour", {"exec": backend, "error": w.error or None})

        def loop() -> None:
            while not self._bh_stop.is_set():
                try:
                    self.behaviour_check()
                except Exception as e:  # noqa: BLE001
                    self.store.event("behaviour_error", {"error": "%s: %s" % (type(e).__name__, str(e)[:200])})
                self._bh_stop.wait(self.cfg["behaviour_interval"])
        self._bh_thread = threading.Thread(target=loop, name="draco-behaviour", daemon=True)
        self._bh_thread.start()
        return backend

    def stop_behaviour(self) -> None:
        self._bh_stop.set()
        if self.exec_watcher is not None:
            self.exec_watcher.stop()
        if self._bh_thread is not None:
            self._bh_thread.join(timeout=5)

    def alerts(self, status: str = "open", limit: int = 100) -> list:
        where = "" if status == "all" else "WHERE status = ?"
        args = () if status == "all" else (status,)
        return [self._alert(r) for r in self.store.all("SELECT * FROM draco_alerts " + where + " ORDER BY last_at DESC LIMIT ?", args + (limit,))]

    @staticmethod
    def _alert(r) -> dict:
        return {"id": r["id"], "rule": r["rule"], "severity": r["severity"], "title": r["title"], "details": json.loads(r["details"]),
                "count": r["count"], "firstAt": iso(r["first_at"]), "lastAt": iso(r["last_at"]), "status": r["status"],
                "actedBy": r["acted_by"], "actedAt": iso(r["acted_at"])}

    def alert(self, aid: str) -> Optional[dict]:
        """One alert by its id, however old: a list has a limit and leaves the oldest out."""
        r = self.store.one("SELECT * FROM draco_alerts WHERE id = ?", (aid,))
        return self._alert(r) if r is not None else None

    def ack_alert(self, aid: str, by: str) -> Optional[dict]:
        if self.store.run("UPDATE draco_alerts SET status = 'acknowledged', acted_by = ?, acted_at = ? WHERE id = ? AND status = 'open'",
                          (by[:100], int(time.time()), aid)) != 1:
            return None
        self.store.event("alert_ack", {"id": aid, "by": by})
        return self.alert(aid)

    def stop_alert_process(self, aid: str, by: str, confirm: str) -> Tuple[str, Optional[dict]]:
        """Stops (SIGTERM) the process of an exec alert, only if it is still the same process. Needs the id again."""
        r = self.store.one("SELECT * FROM draco_alerts WHERE id = ?", (aid,))
        if r is None:
            return "missing", None
        if confirm != aid:
            return "confirmation_required", None
        if not r["pid"]:
            return "no_process", None
        p = read_proc(int(r["pid"]), self.proc_root)
        if p is None or (r["pid_start"] and p["start"] != r["pid_start"]):
            return "process_gone", None
        os.kill(int(r["pid"]), signal.SIGTERM)
        self.store.run("UPDATE draco_alerts SET status = 'stopped', acted_by = ?, acted_at = ? WHERE id = ?", (by[:100], int(time.time()), aid))
        self.store.event("alert_stop", {"id": aid, "pid": r["pid"], "exe": p["exe"], "by": by})
        return "ok", self.alert(aid)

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
            here, here_args = at_or_under("path", s["target"])
            hit = self.store.one("SELECT signature FROM draco_files WHERE " + here + " AND deleted = 0 AND scan_result = 'infected' LIMIT 1", here_args)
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
            # D5/D6
            "behaviour": self.exec_watcher.backend if self.exec_watcher else "off",
            "behaviourStats": dict(self.exec_watcher.stats) if self.exec_watcher else {"execs": 0, "overflows": 0},
            "openAlerts": one("SELECT COUNT(*) n FROM draco_alerts WHERE status = 'open'"),
            "openHighAlerts": one("SELECT COUNT(*) n FROM draco_alerts WHERE status = 'open' AND severity = 'high'"),
            # D8: "off", "pending" (on, nothing sent yet), "ok" or "failing".
            "hubReport": self.hub.state,
            "hubLastReportAt": iso(self.hub.last_at),
        }


SUMMARY_SCHEMA = 1


def public_summary(agent: "Agent", now: Optional[int] = None) -> dict:
    """D7: what a dashboard may show. The summary's counts and states, and per open alert only its rule,
    level, title, count and dates: never a path, a command line or a file name."""
    s = agent.summary()
    alerts = [{k: a[k] for k in ("rule", "severity", "title", "count", "firstAt", "lastAt")} for a in agent.alerts("open", 20)]
    return {"schema": SUMMARY_SCHEMA, "product": "draco-agent", "writtenAt": iso(int(time.time()) if now is None else now),
            "summary": {k: s.get(k) for k in ("engineStatus", "engine", "engineVersion", "signatures", "signaturesUpdatedAt", "filesTracked",
                                              "queuedScans", "threatsDetected", "highRisk", "quarantineItems", "lastScan", "realtime",
                                              "realtimeBackend", "autoQuarantine", "behaviour", "openAlerts", "openHighAlerts",
                                              "hubReport", "hubLastReportAt")},
            "openAlerts": alerts}


def write_summary(agent: "Agent", path: str) -> bool:
    """Writes the public summary atomically (temp file and rename), readable by everyone (0644), in a folder
    that is created once (0755) and never removed, so a dashboard's mount of it stays valid across restarts."""
    if not path:
        return False
    folder = os.path.dirname(os.path.abspath(path))
    if not os.path.isdir(folder):
        os.makedirs(folder, exist_ok=True)
        os.chmod(folder, 0o755)
    if os.path.exists(os.path.join(folder, "agent.sock")):
        raise ValueError("summary_file must be in a folder of its own, not beside the API socket")
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(public_summary(agent), f, ensure_ascii=False, indent=1)
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)
    return True


class EngineUnavailable(Exception):
    pass


__all__ = ["Agent", "DEFAULTS", "EngineUnavailable", "load_config", "CRITICAL"]
