"""Draco Agent, D1 and D2 (docs/adr/0013): the acceptance gate DRA-*, against a stand-in clamd.

The same gate runs against a real clamd in tests/e2e_agent.py.
"""
import base64
import http.client
import json
import os
import shutil
import socket
import sqlite3
import stat
import tempfile
import time
import unittest

from draco_insomnis.agent import CRITICAL, HIGH, LOW, NORMAL
from draco_insomnis.agent.api import serve
from draco_insomnis.agent.core import Agent, load_config
from draco_insomnis.agent.queue import check_signatures

from fake_clamd import FakeClamd, eicar

SPEC = json.load(open(os.path.join(os.path.dirname(__file__), "..", "src", "draco_insomnis", "agent", "openapi.json"), encoding="utf-8"))
TOKEN = "t" * 64


def validate(value, schema, where="$"):
    """The part of JSON Schema the contract uses: $ref, type (also lists), required, properties, enum, items."""
    if "$ref" in schema:
        node = SPEC
        for part in schema["$ref"].lstrip("#/").split("/"):
            node = node[part]
        return validate(value, node, where)
    types = schema.get("type")
    if types:
        types = types if isinstance(types, list) else [types]
        ok = {
            "object": isinstance(value, dict), "array": isinstance(value, list), "string": isinstance(value, str),
            "integer": isinstance(value, int) and not isinstance(value, bool), "boolean": isinstance(value, bool), "null": value is None,
            "number": isinstance(value, (int, float)) and not isinstance(value, bool),
        }
        assert any(ok[t] for t in types), "%s: %r is not %s" % (where, value, types)
    if "enum" in schema and value is not None:
        assert value in schema["enum"], "%s: %r not in %s" % (where, value, schema["enum"])
    if isinstance(value, dict):
        for k in schema.get("required", []):
            assert k in value, "%s: missing %s" % (where, k)
        for k, sub in schema.get("properties", {}).items():
            if k in value:
                validate(value[k], sub, where + "." + k)
    if isinstance(value, list) and "items" in schema:
        for i, v in enumerate(value):
            validate(v, schema["items"], "%s[%d]" % (where, i))


class UnixConn(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=30)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(30)
        self.sock.connect(self.path)


class AgentCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="draco-agent-")
        self.root = os.path.join(self.tmp, "srv")
        self.uploads = os.path.join(self.root, "uploads")
        os.makedirs(self.uploads)
        self.clamd = FakeClamd()
        self.cfg = load_config(None)
        self.cfg.update({
            "roots": [self.root], "critical": [self.uploads], "db": os.path.join(self.tmp, "agent.db"),
            "quarantine": os.path.join(self.tmp, "quarantine"), "clamd": self.clamd.address, "clamd_timeout": 5,
            "socket": "", "token_file": os.path.join(self.tmp, "token"),
        })
        self.agent = Agent(self.cfg)

    def tearDown(self):
        self.agent.store.close()
        self.clamd.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write(self, rel, data=b"hello\n", mode=0o644):
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data)
        os.chmod(path, mode)
        return path


class Gate(AgentCase):
    def test_dra_file_001_inventory_lists_every_file_with_its_hash(self):
        for i in range(100):
            self.write("docs/f%03d.txt" % i, b"file %d\n" % i)
        inv = self.agent.inventory.sync(self.cfg["roots"], queue=self.agent.queue)
        self.assertEqual(100, inv["new"])
        rows = self.agent.store.all("SELECT sha256, size, mtime FROM draco_files")
        self.assertEqual(100, len(rows))
        self.assertTrue(all(len(r["sha256"]) == 64 and r["size"] > 0 and r["mtime"] > 0 for r in rows))
        self.assertEqual(0, inv["unreadable"])

    def test_dra_file_002_only_changed_files_are_queued_again(self):
        paths = [self.write("docs/f%03d.txt" % i, b"file %d\n" % i) for i in range(100)]
        self.agent.cycle()
        self.assertEqual(0, self.agent.queue.waiting())
        streams = len(self.clamd.streams)
        for p in paths[:5]:
            with open(p, "ab") as f:
                f.write(b"more\n")
        os.utime(paths[5], ns=(time.time_ns(), time.time_ns() + 10**9))  # touched, same content
        out = self.agent.cycle()
        self.assertEqual(5, out["inventory"]["changed"])
        self.assertEqual(1, out["inventory"]["touched"], "same content: details updated, not scanned")
        self.assertEqual(94, out["inventory"]["unchanged"])
        self.assertEqual(6, out["inventory"]["hashed"], "unchanged files are not read")
        self.assertEqual(5, len(self.clamd.streams) - streams, "only the 5 changed files reach clamd")
        again = self.agent.cycle()
        self.assertEqual(0, again["scan"]["scanned"], "a third pass with nothing changed scans nothing")

    def test_dra_scan_001_and_002_clean_and_eicar(self):
        clean = self.write("a.txt", b"just text\n")
        bad = self.write("uploads/invoice.pdf.exe", eicar())
        out = self.agent.cycle()
        self.assertEqual(1, out["scan"]["infected"])
        rows = {r["path"]: r for r in self.agent.store.all("SELECT path, scan_result, signature FROM draco_files")}
        self.assertEqual("clean", rows[clean]["scan_result"])
        self.assertEqual("infected", rows[bad]["scan_result"])
        self.assertIn("EICAR", rows[bad]["signature"])
        self.assertTrue(os.path.exists(bad), "automatic quarantine is off: nothing is moved")
        ev = self.agent.store.all("SELECT kind, data FROM draco_events WHERE kind = 'detection'")
        self.assertEqual(1, len(ev))
        self.assertEqual(1, self.agent.summary()["threatsDetected"])

    def test_an_infected_file_and_its_detection_are_saved_together(self):
        """Read from another connection at each step: never one without the other (a stop, or a reader, in between)."""
        bad = self.write("uploads/x.php", eicar())
        self.agent.inventory.sync([bad], queue=self.agent.queue)
        real = self.agent.store.event
        seen = []

        def event(kind, data, at=None):
            other = sqlite3.connect(self.cfg["db"], timeout=5)
            try:
                seen.append((kind, other.execute("SELECT scan_result FROM draco_files WHERE path = ?", (bad,)).fetchone()[0]))
            finally:
                other.close()
            return real(kind, data, at)

        self.agent.store.event = event
        self.agent.queue.run(self.agent.provider)
        self.assertEqual([("detection", None)], seen, "the result is not visible before its detection is written")
        self.assertEqual("infected", self.agent.store.one("SELECT scan_result FROM draco_files WHERE path = ?", (bad,))["scan_result"])
        self.assertEqual(0, self.agent.store.verify_events()["broken"])

    def test_dra_quar_001_and_002_quarantine_and_restore(self):
        bad = self.write("uploads/x.php", eicar(), 0o640)
        self.agent.cycle()
        fid = self.agent.store.one("SELECT id FROM draco_files WHERE path = ?", (bad,))["id"]
        item = self.agent.quarantine.isolate(fid, "ana", "test")
        self.assertFalse(os.path.exists(bad))
        qpath = os.path.join(self.cfg["quarantine"], item["id"])
        self.assertEqual(0o400, stat.S_IMODE(os.stat(qpath).st_mode))
        self.assertEqual(0o700, stat.S_IMODE(os.stat(self.cfg["quarantine"]).st_mode))
        self.assertEqual(1, self.agent.summary()["quarantineItems"])
        self.assertEqual(0, self.agent.summary()["threatsDetected"], "an isolated file is no longer a live threat")
        back = self.agent.quarantine.restore(item["id"], "ana")
        self.assertEqual("restored", back["state"])
        self.assertTrue(os.path.exists(bad))
        self.assertEqual(0o640, stat.S_IMODE(os.stat(bad).st_mode), "mode as it was")
        self.assertEqual(1, self.agent.summary()["threatsDetected"], "restored by a person, still an infected file: still shown")
        kinds = [r["kind"] for r in self.agent.store.all("SELECT kind FROM draco_events ORDER BY id")]
        self.assertIn("quarantine", kinds)
        self.assertIn("restore", kinds)

    def test_purge_needs_the_id_again(self):
        bad = self.write("uploads/y.php", eicar())
        self.agent.cycle()
        fid = self.agent.store.one("SELECT id FROM draco_files WHERE path = ?", (bad,))["id"]
        item = self.agent.quarantine.isolate(fid, "ana")
        from draco_insomnis.agent.quarantine import QuarantineError
        with self.assertRaises(QuarantineError):
            self.agent.quarantine.purge(item["id"], "ana", "yes")
        gone = self.agent.quarantine.purge(item["id"], "ana", item["id"])
        self.assertEqual("deleted", gone["state"])
        self.assertFalse(os.path.exists(os.path.join(self.cfg["quarantine"], item["id"])))

    def test_dra_queue_001_priorities(self):
        for i in range(5):
            self.write("media/l%d.jpg" % i, b"low %d" % i)
        for i in range(5):
            self.write("bin/h%d.sh" % i, b"high %d" % i)
        for i in range(5):
            self.write("uploads/c%d.txt" % i, b"critical %d" % i)
        self.agent.inventory.sync(self.cfg["roots"], queue=self.agent.queue)
        order = []
        while True:
            item = self.agent.queue.next()
            if item is None:
                break
            order.append(item["path"])
            self.agent.store.run("UPDATE draco_scan_queue SET status = 'done' WHERE id = ?", (item["qid"],))
        names = [os.path.basename(os.path.dirname(p)) for p in order]
        self.assertEqual(["uploads"] * 5 + ["bin"] * 5 + ["media"] * 5, names)

    def test_new_signatures_requeue_risky_files_first(self):
        self.write("bin/run.sh", b"#!/bin/sh\n", 0o755)
        self.write("media/a.jpg", b"jpg")
        self.write("docs/a.pdf", b"pdf")
        self.agent.cycle()
        self.assertEqual(0, self.agent.queue.waiting())
        self.clamd.version_line = "ClamAV 1.4.3/27844/Tue Dec  1 08:23:01 2026"
        sig = check_signatures(self.agent.store, self.agent.queue, self.agent.provider)
        self.assertTrue(sig["changed"])
        self.assertEqual(3, sig["requeued"])
        self.assertTrue(self.agent.queue.next()["path"].endswith("run.sh"), "programs and scripts first")

    def test_dra_sec_001_clamd_down(self):
        self.write("a.txt")
        self.clamd.close()
        out = self.agent.cycle()
        self.assertIn("error", out["scan"])
        self.assertEqual(1, self.agent.queue.waiting(), "the file stays queued; nothing recorded against it")
        self.assertEqual("degraded", self.agent.summary()["engineStatus"])

    def test_dra_audit_001_sealed_record(self):
        self.write("uploads/z.php", eicar())
        self.agent.cycle()
        v = self.agent.store.verify_events()
        self.assertEqual(0, v["broken"])
        self.assertGreater(v["entries"], 1)
        self.agent.store.run("UPDATE draco_events SET data = '{}' WHERE kind = 'detection'")
        self.assertNotEqual(0, self.agent.store.verify_events()["broken"])

    def test_links_are_not_followed_and_excluded_folders_skipped(self):
        outside = os.path.join(self.tmp, "outside.txt")
        with open(outside, "wb") as f:
            f.write(b"secret")
        os.symlink(outside, os.path.join(self.root, "link.txt"))
        self.write("node_modules/pkg/index.js", b"x")
        inv = self.agent.inventory.sync(self.cfg["roots"], queue=self.agent.queue)
        self.assertEqual(0, inv["seen"])

    def test_excludes_by_absolute_path_and_pattern(self):
        self.agent.inventory.excludes = ["cache", self.root + "/backups", self.root + "/volumes/*mysql*"]
        self.write("backups/old.tar", b"x")
        self.write("volumes/app_mysql_data/ibdata1", b"x")
        self.write("volumes/app_files/a.txt", b"kept")
        self.write("deep/cache/x.js", b"x")
        inv = self.agent.inventory.sync(self.cfg["roots"], queue=self.agent.queue)
        self.assertEqual(1, inv["seen"])
        self.assertEqual(1, len(self.agent.store.all("SELECT 1 FROM draco_files WHERE path LIKE ?", ("%app_files/a.txt",))))

    def test_a_folder_never_takes_in_its_neighbours(self):
        # «_» was a wildcard and case did not count: a pass over one folder gave the other's files up as deleted.
        names = ("a_b/f.php", "aXb/f.php", "A_B/f.php", "a_b.old/f.php", "a_b0/f.php", "100%/f.php", "100x/f.php")
        for n in names:
            self.write(n)
        self.agent.cycle()
        for folder in ("a_b", "100%"):
            out = self.agent.inventory.sync([os.path.join(self.root, folder)], queue=self.agent.queue)
            self.assertEqual((1, 0), (out["seen"], out["gone"]), folder)
        self.assertEqual(len(names), len(self.agent.store.all("SELECT 1 FROM draco_files WHERE deleted = 0")))
        os.unlink(os.path.join(self.root, "a_b", "f.php"))
        self.assertEqual(1, self.agent.inventory.sync([os.path.join(self.root, "a_b")])["gone"], "its own files are still missed")
        self.assertEqual(len(names) - 1, self.agent.inventory.sync([self.root])["seen"])

    def test_dra_perf_002_one_changed_file_never_reads_the_whole_inventory(self):
        path = self.write("uploads/x.php")
        self.agent.cycle()
        ran = []
        self.agent.store.db.set_trace_callback(ran.append)
        with open(path, "ab") as f:
            f.write(b"more")
        self.agent._realtime_path(path)
        self.assertEqual(1, self.agent.flush_realtime())
        self.agent.queue.next(prefix=self.root, max_priority=0)
        self.agent.store.db.set_trace_callback(None)
        ran = [q for q in dict.fromkeys(ran) if "draco_files" in q and q.split()[0] in ("SELECT", "UPDATE", "DELETE")]
        self.assertGreaterEqual(len(ran), 4)
        for q in ran:
            plan = [r[3] for r in self.agent.store.db.execute("EXPLAIN QUERY PLAN " + q)]
            self.assertFalse([p for p in plan if p.startswith("SCAN")], q)

    def test_dra_perf_003_finished_scans_are_tidied_now_and_then_not_after_each_file(self):
        self.agent.cycle()
        old = int(time.time()) - 31 * 86400
        self.write("docs/a.txt")
        ran = []
        self.agent.store.db.set_trace_callback(ran.append)
        for i in range(3):
            self.write("docs/a.txt", b"%d" % i)
            self.agent.cycle()
        self.agent.store.db.set_trace_callback(None)
        self.assertFalse([q for q in ran if q.startswith("DELETE FROM draco_scan_queue WHERE status IN")])
        self.agent.store.run("UPDATE draco_scan_queue SET completed_at = ?", (old,))
        self.agent.queue._tidied -= 3600
        self.agent.queue.run(self.agent.provider)
        self.assertEqual(0, self.agent.store.one("SELECT COUNT(*) n FROM draco_scan_queue")["n"], "an hour later, they go")

    def test_dra_perf_001_second_pass_is_a_fraction_of_the_first(self):
        n = int(os.environ.get("DRACO_PERF_FILES", "2000"))
        for i in range(n):
            self.write("bulk/%02d/f%05d.txt" % (i % 50, i), os.urandom(2048))
        t0 = time.monotonic()
        first = self.agent.cycle()
        t1 = time.monotonic()
        second = self.agent.cycle()
        t2 = time.monotonic()
        self.assertEqual(n, first["scan"]["scanned"])
        self.assertEqual(0, second["scan"]["scanned"])
        self.assertLess(t2 - t1, 0.10 * (t1 - t0), "second %.3fs vs first %.3fs" % (t2 - t1, t1 - t0))


class Api(AgentCase):
    def setUp(self):
        super().setUp()
        self.sock = os.path.join(self.tmp, "agent.sock")
        self.servers = serve(self.agent, TOKEN, self.sock)

    def tearDown(self):
        for s in self.servers:
            s.shutdown()
            s.server_close()
        super().tearDown()

    def call(self, method, path, body=None, token=TOKEN):
        c = UnixConn(self.sock)
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = "Bearer " + token
        c.request(method, "/api/v1" + path, json.dumps(body) if body is not None else None, headers)
        r = c.getresponse()
        data = json.loads(r.read().decode() or "{}")
        c.close()
        return r.status, data

    def schema_for(self, path, method, status):
        for tpl, ops in SPEC["paths"].items():
            pat = "^" + "".join("[^/]+" if part.startswith("{") else part for part in tpl.split("/")[1:]).replace("[^/]+", "[^/]+") + "$"
            import re
            rx = "^/" + "/".join("[^/]+" if p.startswith("{") else re.escape(p) for p in tpl.split("/")[1:]) + "$"
            if re.match(rx, path) and method.lower() in ops:
                resp = ops[method.lower()]["responses"][str(status)]
                if "$ref" in resp:
                    resp = SPEC["components"]["responses"][resp["$ref"].rsplit("/", 1)[1]]
                return resp["content"]["application/json"]["schema"]
        raise AssertionError("no contract for %s %s %s" % (method, path, status))

    def checked(self, method, path, body=None, expect=200):
        status, data = self.call(method, path, body)
        self.assertEqual(expect, status, data)
        validate(data, self.schema_for(path, method, status), method + " " + path)
        return data

    def test_dra_api_001_every_answer_matches_the_contract(self):
        bad = self.write("uploads/e.php", eicar())
        self.write("docs/ok.txt", b"ok")
        scan = self.checked("POST", "/scans", {"target": self.root, "mode": "directory"}, 202)
        self.agent.process_scans()
        done = self.checked("GET", "/scans/" + scan["scanId"])
        self.assertEqual("completed", done["status"])
        self.assertEqual("infected", done["result"])
        stream = self.checked("POST", "/scans", {"mode": "stream", "filename": "up.bin", "content": base64.b64encode(eicar()).decode()}, 202)
        self.assertEqual("infected", stream["result"])
        fid = self.agent.store.one("SELECT id FROM draco_files WHERE path = ?", (bad,))["id"]
        self.checked("GET", "/inventory/files/" + fid)
        self.checked("POST", "/inventory/files", {"path": os.path.join(self.root, "docs/ok.txt")}, 201)
        self.checked("GET", "/inventory/changed")
        self.checked("GET", "/risk/" + fid)
        self.checked("GET", "/risk")
        self.checked("GET", "/engine/status")
        summary = self.checked("GET", "/dashboard/summary")
        self.assertEqual(1, summary["threatsDetected"])
        item = self.checked("POST", "/quarantine", {"fileId": fid, "reason": "test", "requestedBy": "ana"}, 202)
        self.checked("GET", "/quarantine")
        err = self.checked("POST", "/quarantine/%s/restore" % item["id"], {}, 400)
        self.assertEqual("APPROVAL_REQUIRED", err["code"])
        self.checked("POST", "/quarantine/%s/restore" % item["id"], {"approvedBy": "ana"})
        self.checked("GET", "/events/verify")
        self.checked("GET", "/scans/scan_nope", None, 404)
        self.checked("POST", "/scans", {"target": "/etc/passwd"}, 403)

    def test_token_is_required(self):
        status, data = self.call("GET", "/dashboard/summary", token="")
        self.assertEqual(401, status)
        validate(data, SPEC["components"]["schemas"]["Error"])
        status, _ = self.call("GET", "/dashboard/summary", token="wrong")
        self.assertEqual(401, status)

    def test_dra_sec_001_api_says_503_when_clamd_is_down(self):
        self.write("docs/a.txt")
        self.clamd.close()
        data = self.checked("POST", "/scans", {"target": self.root}, 503)
        self.assertEqual("ENGINE_UNAVAILABLE", data["code"])
        self.assertEqual("degraded", self.checked("GET", "/dashboard/summary")["engineStatus"])


if __name__ == "__main__":
    unittest.main()
