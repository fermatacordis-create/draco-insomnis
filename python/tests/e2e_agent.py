"""Draco Agent against a real clamd (docs/adr/0013): the image of tests/e2e/clamd, with its test signatures.

    docker run -d --name clamd -p 127.0.0.1:3310:3310 draco-clamd:test
    PYTHONPATH=python/src python3 python/tests/e2e_agent.py tcp://127.0.0.1:3310

The same gate as tests/test_agent.py (DRA-*), with the real engine: inventory, incremental pass, EICAR,
quarantine and restore, the API over its unix socket, the sealed record, and «scan» from the command line.
"""
import base64
import http.client
import json
import os
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time

from draco_insomnis.agent.api import serve
from draco_insomnis.agent.core import Agent, load_config

ADDRESS = sys.argv[1] if len(sys.argv) > 1 else "tcp://127.0.0.1:3310"
EICAR = base64.b64decode("WDVPIVAlQEFQWzRcUFpYNTQoUF4pN0NDKTd9JEVJQ0FSLVNUQU5EQVJELUFOVElWSVJVUy1URVNULUZJTEUhJEgrSCo=")
fails = 0


def check(name, ok, extra=""):
    global fails
    print(("  OK   " if ok else "  FAIL ") + name + (f" ({extra})" if extra and not ok else ""))
    fails += 0 if ok else 1


class UnixConn(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=60)
        self.p = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect(self.p)


tmp = tempfile.mkdtemp(prefix="draco-agent-e2e-")
root = os.path.join(tmp, "srv")
uploads = os.path.join(root, "uploads")
os.makedirs(uploads)
cfg = load_config(None)
cfg.update({"roots": [root], "critical": [uploads], "db": os.path.join(tmp, "agent.db"), "quarantine": os.path.join(tmp, "q"),
            "clamd": ADDRESS, "socket": "", "token_file": os.path.join(tmp, "token")})
try:
    for i in range(200):
        with open(os.path.join(root, "f%03d.txt" % i), "w") as f:
            f.write("file %d\n" % i)
    bad = os.path.join(uploads, "invoice.pdf.exe")
    with open(bad, "wb") as f:
        f.write(EICAR)
    os.chmod(bad, 0o640)
    agent = Agent(cfg)
    print("Draco Agent against %s" % ADDRESS)
    check("DRA-SEC: clamd answers", agent.provider.health() == "healthy")
    first = agent.cycle()
    check("DRA-FILE-001: 201 files listed, each with a hash", first["inventory"]["new"] == 201, json.dumps(first["inventory"]))
    check("DRA-SCAN-001/002: 200 clean, 1 infected", first["scan"]["clean"] == 200 and first["scan"]["infected"] == 1, json.dumps(first["scan"]))
    row = agent.store.one("SELECT id, signature FROM draco_files WHERE path = ?", (bad,))
    check("EICAR named by the real engine", bool(row and row["signature"] and "EICAR" in row["signature"].upper()), row["signature"] if row else "")
    check("automatic quarantine is off: the file is still there", os.path.exists(bad))
    with open(os.path.join(root, "f000.txt"), "a") as f:
        f.write("changed\n")
    second = agent.cycle()
    check("DRA-FILE-002: one changed file, the rest skipped", second["inventory"]["changed"] == 1 and second["scan"]["scanned"] == 1
          and second["inventory"]["hashed"] == 1, json.dumps(second["inventory"]))
    item = agent.quarantine.isolate(row["id"], "e2e", "test")
    check("DRA-QUAR-001: isolated, read-only", not os.path.exists(bad) and stat.S_IMODE(os.stat(os.path.join(cfg["quarantine"], item["id"])).st_mode) == 0o400)
    agent.quarantine.restore(item["id"], "e2e")
    check("DRA-QUAR-002: restored with its mode", os.path.exists(bad) and stat.S_IMODE(os.stat(bad).st_mode) == 0o640)
    sock = os.path.join(tmp, "agent.sock")
    servers = serve(agent, "e2e-token", sock)
    c = UnixConn(sock)
    c.request("POST", "/api/v1/scans", json.dumps({"mode": "stream", "filename": "x.bin", "content": base64.b64encode(EICAR).decode()}),
              {"Authorization": "Bearer e2e-token", "Content-Type": "application/json"})
    r = c.getresponse()
    body = json.loads(r.read())
    check("API: a stream with EICAR is infected", r.status == 202 and body.get("result") == "infected", json.dumps(body))
    c = UnixConn(sock)
    c.request("GET", "/api/v1/dashboard/summary", headers={"Authorization": "Bearer e2e-token"})
    summary = json.loads(c.getresponse().read())
    check("DRA dashboard: healthy, engine version and signatures", summary["engineStatus"] == "healthy" and bool(summary["engineVersion"]), json.dumps(summary))
    for s in servers:
        s.shutdown()
    check("DRA-AUDIT-001: the sealed record verifies", agent.store.verify_events()["broken"] == 0)
    agent.store.close()
    with open(os.path.join(tmp, "agent.json"), "w") as f:
        json.dump({k: cfg[k] for k in ("roots", "critical", "db", "quarantine", "clamd", "socket", "token_file")}, f)
    p = subprocess.run([sys.executable, "-m", "draco_insomnis.agent", "scan", "--config", os.path.join(tmp, "agent.json")],
                       capture_output=True, text=True, env=dict(os.environ))
    check("python -m draco_insomnis.agent scan: exit 1 (something found), nothing rescanned", p.returncode == 1 and "scanned 0:" in p.stdout, p.stdout + p.stderr)
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("e2e agent: %s" % ("all good" if fails == 0 else "%d failed" % fails))
sys.exit(1 if fails else 0)
