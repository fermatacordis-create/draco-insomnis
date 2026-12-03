"""D8 (docs/adr/0013): the optional summary for the OPNV Hub. Off by default; when on, counts, versions,
signature names and SHA-256 only; never a path, a file name or a command line; commands in the answer are
ignored; the key stays private and never follows a redirect."""
import http.server
import json
import os
import shutil
import tempfile
import threading
import unittest

from draco_insomnis.agent.core import Agent, load_config
from draco_insomnis.agent.hub import HEARTBEAT_PATH, HubConfigError, check_url

from fake_clamd import FakeClamd, eicar

KEY = "k" * 40


class FakeHub(http.server.ThreadingHTTPServer):
    def __init__(self):
        self.requests = []
        self.reply = (200, {"status": "ok", "heartbeat": {}, "commands": []})
        hub = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                hub.requests.append({"path": self.path, "auth": self.headers.get("Authorization"), "raw": body.decode("utf-8")})
                code, answer = hub.reply
                self.send_response(code)
                if code in (301, 302, 307, 308):
                    self.send_header("Location", "/elsewhere")
                self.send_header("Content-Type", "application/json")
                data = json.dumps(answer).encode()
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        super().__init__(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.serve_forever, daemon=True).start()

    @property
    def url(self):
        return "http://127.0.0.1:%d" % self.server_address[1]


class HubReport(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="draco-hub-")
        self.root = os.path.join(self.tmp, "srv", "secret-client-name")
        os.makedirs(self.root)
        self.clamd = FakeClamd()
        self.hub = FakeHub()
        self.key = os.path.join(self.tmp, "hub.key")
        with open(self.key, "w") as f:
            f.write(KEY + "\n")
        os.chmod(self.key, 0o600)
        self.agents = []

    def tearDown(self):
        for a in self.agents:
            a.store.close()
        self.hub.shutdown()
        self.hub.server_close()
        self.clamd.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def agent(self, **over):
        cfg = load_config(None)
        cfg.update({"roots": [os.path.join(self.tmp, "srv")], "db": os.path.join(self.tmp, "a%d.db" % len(self.agents)),
                    "quarantine": os.path.join(self.tmp, "q"), "clamd": self.clamd.address, "socket": "",
                    "token_file": os.path.join(self.tmp, "t"), "realtime": False, "dpkg_info": os.path.join(self.tmp, "no-dpkg"),
                    "summary_file": ""})
        cfg.update(over)
        a = Agent(cfg)
        self.agents.append(a)
        return a

    def on(self, **over):
        return self.agent(hub_report=True, hub_url=self.hub.url, hub_site_id="minipc-test", hub_key_file=self.key, **over)

    def events(self, a, kind):
        return [json.loads(r["data"]) for r in a.store.all("SELECT data FROM draco_events WHERE kind = ? ORDER BY id", (kind,))]

    def test_off_by_default(self):
        a = self.agent()
        self.assertFalse(load_config(None)["hub_report"])
        self.assertEqual("off", a.hub.report())
        self.assertEqual("off", a.summary()["hubReport"])
        self.assertEqual([], self.hub.requests)

    def test_sends_counts_signatures_and_hashes_only(self):
        with open(os.path.join(self.root, "invoice.pdf.exe"), "wb") as f:
            f.write(eicar())
        a = self.on()
        a.cycle()
        a.raise_alert({"rule": "tmp_exec", "severity": "high", "title": "A program ran from a temporary folder",
                       "details": {"exe": "/tmp/.x/kworker", "cmdline": "kworker --pass hunter2", "pid": 1}})
        self.assertEqual("pending", a.summary()["hubReport"])
        self.assertEqual("ok", a.hub.report())
        self.assertEqual(1, len(self.hub.requests))
        req = self.hub.requests[0]
        self.assertEqual(HEARTBEAT_PATH, req["path"])
        self.assertEqual("Bearer " + KEY, req["auth"])
        body = json.loads(req["raw"])
        self.assertEqual("minipc-test", body["site_id"])
        draco = body["meta"]["draco"]
        self.assertEqual(1, draco["summary"]["threatsDetected"])
        self.assertEqual(1, len(draco["detections"]))
        det = draco["detections"][0]
        self.assertEqual(["signature", "sha256", "files"], list(det))
        self.assertRegex(det["sha256"], "^[0-9a-f]{64}$")
        self.assertTrue(det["signature"])
        for leak in ("secret-client-name", "invoice", "kworker", "hunter2", "/tmp/", self.tmp, KEY):
            self.assertNotIn(leak, req["raw"], "no paths, file names, command lines or the key in the body")
        self.assertEqual("ok", a.summary()["hubReport"])
        self.assertIsNotNone(a.summary()["hubLastReportAt"])

    def test_commands_in_the_answer_are_ignored(self):
        self.hub.reply = (200, {"status": "ok", "commands": [{"id": "c1", "command": "quarantine_purge"}, {"id": "c2", "command": "x"}]})
        a = self.on()
        self.assertEqual("ok", a.hub.report())
        self.assertEqual(2, a.hub.ignored_commands)
        self.assertEqual([{"count": 2}], self.events(a, "hub_commands_ignored"))

    def test_key_readable_by_others_is_refused_before_sending(self):
        os.chmod(self.key, 0o644)
        a = self.on()
        self.assertEqual("failing", a.hub.report())
        self.assertEqual([], self.hub.requests, "nothing goes out with a key others can read")
        self.assertIn("chmod 600", self.events(a, "hub_report")[0]["error"])

    def test_redirects_are_refused(self):
        self.hub.reply = (307, {})
        a = self.on()
        self.assertEqual("failing", a.hub.report())
        self.assertEqual([HEARTBEAT_PATH], [r["path"] for r in self.hub.requests], "the key never follows a redirect")

    def test_only_changes_of_state_are_recorded(self):
        self.hub.reply = (401, {"status": "error"})
        a = self.on()
        for _ in range(3):
            self.assertEqual("failing", a.hub.report())
        self.hub.reply = (200, {"status": "ok"})
        a.hub.report()
        a.hub.report()
        self.assertEqual(["failing", "ok"], [e["state"] for e in self.events(a, "hub_report")])
        self.assertEqual(401, self.events(a, "hub_report")[0]["http"])

    def test_settings_are_checked_at_start(self):
        for url in ("http://hub.example.com", "ftp://hub.example.com", "https://u:p@hub.example.com", "https://hub.example.com/?x=1", ""):
            with self.assertRaises(HubConfigError, msg=url):
                check_url(url)
        self.assertEqual("https://hub.example.com", check_url("https://hub.example.com/"))
        with self.assertRaises(HubConfigError):
            self.agent(hub_report=True, hub_url="https://hub.example.com", hub_site_id="")
        with self.assertRaises(HubConfigError):
            self.agent(hub_report=True, hub_url="http://hub.example.com", hub_site_id="x")


if __name__ == "__main__":
    unittest.main()
