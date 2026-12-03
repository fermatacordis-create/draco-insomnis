"""Draco Agent from the command line (docs/adr/0013).

    python -m draco_insomnis.agent run [--config /etc/draco/agent.json]    # the service (systemd runs this)
    python -m draco_insomnis.agent scan [--config …] [--json]              # one cycle now, then exit
    python -m draco_insomnis.agent status [--config …]                     # the dashboard summary
    python -m draco_insomnis.agent quarantine list
    python -m draco_insomnis.agent quarantine add <path> --by <name>
    python -m draco_insomnis.agent quarantine restore <id> --by <name>
    python -m draco_insomnis.agent quarantine purge <id> --by <name> --confirm <id>
    python -m draco_insomnis.agent verify                                  # the sealed record

Exit codes of «scan»: 0 nothing found, 1 something found, 2 the engine does not answer.
"""
from __future__ import annotations

import http.client
import json
import os
import signal
import socket
import sys
import threading
import time
from typing import Optional, Tuple

from .api import read_token, serve
from .core import Agent, load_config, write_summary
from .quarantine import QuarantineError

DEFAULT_CONFIG = "/etc/draco/agent.json"


def _opt(args: list, name: str, default: str = "") -> str:
    if name in args:
        i = args.index(name)
        val = args[i + 1] if i + 1 < len(args) else ""
        del args[i:i + 2]
        return val
    return default


def run_service(agent: Agent) -> int:
    cfg = agent.cfg
    token = read_token(cfg["token_file"])
    wake = threading.Event()
    servers = serve(agent, token, cfg["socket"], cfg["listen"], wake)
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: (stop.set(), wake.set()))
    agent.store.event("start", {"roots": cfg["roots"], "autoQuarantine": cfg["auto_quarantine"], "engine": agent.provider.name})
    agent.start_realtime()  # D3: its own worker scans what is written, even during a long pass
    agent.start_behaviour()  # D5/D6: programs, persistence and ports, checked by rules that only alert
    next_cycle = 0.0
    next_sig = 0.0
    next_summary = 0.0
    next_hub = time.time() + 60  # the first report after the service has settled
    while not stop.is_set():
        now = time.time()
        try:
            agent.process_scans()
            if now >= next_cycle and cfg["roots"]:
                agent.cycle()
                next_cycle = time.time() + cfg["interval_minutes"] * 60
                next_sig = time.time() + cfg["signature_check_minutes"] * 60
            elif now >= next_sig:
                from .queue import check_signatures
                check_signatures(agent.store, agent.queue, agent.provider)
                next_sig = time.time() + cfg["signature_check_minutes"] * 60
            if agent.queue.waiting():
                # Rescans after new signatures, a little at a time between API requests.
                agent.queue.run(agent.provider, deadline=time.time() + 20, pause=cfg["pause"], on_found=agent._found, on_scanned=agent._scored)
            elif agent.rescore_pending(1000):
                # D4: files listed before the risk engine, a thousand at a time while nothing else waits.
                wake.set()
        except Exception as e:  # noqa: BLE001 - the service keeps going; the error is in the record
            agent.store.event("cycle_error", {"error": "%s: %s" % (type(e).__name__, str(e)[:200])})
        if cfg["summary_file"] and time.time() >= next_summary:
            try:
                write_summary(agent, cfg["summary_file"])  # D7: what the MiniPC console shows
            except Exception as e:  # noqa: BLE001
                agent.store.event("summary_error", {"error": "%s: %s" % (type(e).__name__, str(e)[:200])})
            next_summary = time.time() + 60
        if agent.hub.enabled and time.time() >= next_hub:
            try:
                agent.hub.report()  # D8: optional, off by default
            except Exception as e:  # noqa: BLE001
                agent.store.event("hub_error", {"error": "%s: %s" % (type(e).__name__, str(e)[:200])})
            next_hub = time.time() + max(5, cfg["hub_interval_minutes"]) * 60
        wake.wait(5 if agent.queue.waiting() else 30)
        wake.clear()
    agent.stop_realtime()
    agent.stop_behaviour()
    for s in servers:
        s.shutdown()
    agent.store.event("stop", {})
    return 0


class _UnixConn(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: float = 120):
        super().__init__("localhost", timeout=timeout)
        self._path = path

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self._path)


class ApiClient:
    """The running service, through its unix socket and token."""

    def __init__(self, cfg: dict):
        self.sock = cfg["socket"]
        self.token = read_token(cfg["token_file"], create=False) if cfg["token_file"] else ""

    def call(self, method: str, path: str, body: Optional[dict] = None) -> Tuple[int, dict]:
        c = _UnixConn(self.sock)
        try:
            c.request(method, "/api/v1" + path, json.dumps(body) if body is not None else None,
                      {"Authorization": "Bearer " + self.token, "Content-Type": "application/json"})
            r = c.getresponse()
            return r.status, json.loads(r.read().decode("utf-8") or "{}")
        finally:
            c.close()

    def up(self) -> bool:
        if not self.sock or not self.token or not os.path.exists(self.sock):
            return False
        try:
            return self.call("GET", "/engine/status")[0] == 200
        except (OSError, ValueError, http.client.HTTPException):
            return False


def _fail(status: int, data: dict) -> int:
    print("%s (%d): %s" % (data.get("code", "ERROR"), status, data.get("message", "")), file=sys.stderr)
    return 2 if status == 503 else 1


def via_api(api: ApiClient, cfg: dict, cmd: str, args: list, as_json: bool) -> int:
    """The same commands as below, asked of the running service."""
    print("(through the running service)", file=sys.stderr)
    if cmd == "status":
        s, d = api.call("GET", "/dashboard/summary")
        print(json.dumps(d, indent=None if as_json else 2))
        return 0 if s == 200 else _fail(s, d)
    if cmd == "verify":
        s, d = api.call("GET", "/events/verify")
        print(json.dumps(d))
        return _fail(s, d) if s != 200 else (0 if d.get("broken") == 0 else 1)
    if cmd == "scan":
        if not cfg["roots"]:
            print("No roots configured: nothing to scan.", file=sys.stderr)
            return 64
        ids = []
        for root in cfg["roots"]:
            if not os.path.isdir(root):
                continue
            s, d = api.call("POST", "/scans", {"target": root, "mode": "directory"})
            if s != 202:
                return _fail(s, d)
            ids.append(d["scanId"])
        done = {}
        while len(done) < len(ids):
            for sid in ids:
                if sid not in done:
                    s, d = api.call("GET", "/scans/" + sid)
                    if d.get("status") in ("completed", "failed"):
                        done[sid] = d
            time.sleep(1 if len(done) < len(ids) else 0)
        if as_json:
            print(json.dumps(list(done.values())))
        else:
            for d in done.values():
                sc = (d.get("counts") or {}).get("scan", {})
                print("%s: %s, scanned %s%s" % (d["target"], d.get("result") or d["status"], sc.get("scanned", 0), (" · " + d["error"]) if d.get("error") else ""))
        if any(d["status"] == "failed" for d in done.values()):
            return 2
        return 1 if api.call("GET", "/dashboard/summary")[1].get("threatsDetected") else 0
    if cmd == "quarantine":
        sub = args.pop(0) if args else "list"
        by = _opt(args, "--by")
        confirm = _opt(args, "--confirm")
        if sub == "list":
            s, d = api.call("GET", "/quarantine")
            print(json.dumps(d.get("items", d), indent=2))
            return 0 if s == 200 else _fail(s, d)
        if not by:
            print("--by <name> is required: who does it.", file=sys.stderr)
            return 64
        if sub == "add" and args:
            s, d = api.call("POST", "/inventory/files", {"path": os.path.abspath(args[0])})
            if s != 201:
                return _fail(s, d)
            s, d = api.call("POST", "/quarantine", {"fileId": d["id"], "requestedBy": by, "reason": "manual"})
        elif sub == "restore" and args:
            s, d = api.call("POST", "/quarantine/%s/restore" % args[0], {"approvedBy": by})
        elif sub == "purge" and args:
            s, d = api.call("POST", "/quarantine/%s/purge" % args[0], {"approvedBy": by, "confirm": confirm})
        else:
            print(__doc__.strip(), file=sys.stderr)
            return 64
        if s >= 400:
            return _fail(s, d)
        print(json.dumps(d))
        return 0
    print(__doc__.strip(), file=sys.stderr)
    return 64


def main(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    config = _opt(args, "--config", os.environ.get("DRACO_AGENT_CONFIG", DEFAULT_CONFIG))
    as_json = "--json" in args
    args = [a for a in args if a != "--json"]
    if not args:
        print(__doc__.strip(), file=sys.stderr)
        return 64
    try:
        cfg = load_config(config)
    except (ValueError, OSError) as e:
        print("config: %s" % e, file=sys.stderr)
        return 64
    cmd = args.pop(0)
    if cmd == "run":
        return run_service(Agent(cfg, exclusive=True))
    # The running service keeps the database to itself: the command line asks it through the API.
    api = ApiClient(cfg)
    if api.up():
        return via_api(api, cfg, cmd, args, as_json)
    agent = Agent(cfg)
    if cmd == "scan":
        if not cfg["roots"]:
            print("No roots configured in %s: nothing to scan." % config, file=sys.stderr)
            return 64
        out = agent.cycle()
        if as_json:
            print(json.dumps(out))
        else:
            inv, sc = out["inventory"], out["scan"]
            print("inventory: %d files, %d new, %d changed, %d unchanged, %d gone" % (inv["seen"], inv["new"], inv["changed"], inv["unchanged"], inv["gone"]))
            print("scanned %d: %d clean, %d infected, %d skipped, %d errors in %ss" % (sc["scanned"], sc["clean"], sc["infected"], sc["skipped"], sc["errors"], out["seconds"]))
            if sc.get("error"):
                print("engine: %s" % sc["error"], file=sys.stderr)
        if out["scan"].get("error"):
            return 2
        return 1 if agent.summary()["threatsDetected"] else 0
    if cmd == "status":
        print(json.dumps(agent.summary(), indent=None if as_json else 2))
        return 0
    if cmd == "verify":
        v = agent.store.verify_events()
        print(json.dumps(v))
        return 0 if v["broken"] == 0 else 1
    if cmd == "quarantine":
        sub = args.pop(0) if args else "list"
        by = _opt(args, "--by")
        confirm = _opt(args, "--confirm")
        try:
            if sub == "list":
                print(json.dumps(agent.quarantine.list(), indent=2))
                return 0
            if not by:
                print("--by <name> is required: who does it.", file=sys.stderr)
                return 64
            if sub == "add" and args:
                r = agent.store.one("SELECT id FROM draco_files WHERE path = ? AND deleted = 0", (os.path.abspath(args[0]),))
                if r is None:
                    print("not in the inventory: run a scan first", file=sys.stderr)
                    return 1
                print(json.dumps(agent.quarantine.isolate(r["id"], by, "manual")))
                return 0
            if sub == "restore" and args:
                print(json.dumps(agent.quarantine.restore(args[0], by)))
                return 0
            if sub == "purge" and args:
                print(json.dumps(agent.quarantine.purge(args[0], by, confirm)))
                return 0
        except QuarantineError as e:
            print("%s: %s" % (e.code, e), file=sys.stderr)
            return 1
    print(__doc__.strip(), file=sys.stderr)
    return 64


if __name__ == "__main__":
    sys.exit(main())
