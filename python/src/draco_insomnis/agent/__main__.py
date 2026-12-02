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

import json
import os
import signal
import sys
import threading
import time

from .api import read_token, serve
from .core import Agent, load_config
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
    next_cycle = 0.0
    next_sig = 0.0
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
        wake.wait(5 if agent.queue.waiting() else 30)
        wake.clear()
    agent.stop_realtime()
    for s in servers:
        s.shutdown()
    agent.store.event("stop", {})
    return 0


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
    agent = Agent(cfg)
    cmd = args.pop(0)
    if cmd == "run":
        return run_service(agent)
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
