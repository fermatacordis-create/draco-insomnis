"""The service keeps the database to itself (docs/adr/0013). On node-02 (2-dic) a command-line pass run
beside the service crashed it with SIGBUS through SQLite's shared -shm file. The service now opens the
database in EXCLUSIVE locking mode (no -shm), and the command line goes through the API while it runs."""
import contextlib
import io
import json
import os
import shutil
import sqlite3
import tempfile
import threading
import unittest

from draco_insomnis.agent import __main__ as cli
from draco_insomnis.agent.api import serve
from draco_insomnis.agent.core import Agent, load_config
from draco_insomnis.agent.store import Store

from fake_clamd import FakeClamd, eicar

TOKEN = "s" * 64


class SingleOwner(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="draco-owner-")
        self.root = os.path.join(self.tmp, "srv")
        os.makedirs(self.root)
        self.clamd = FakeClamd()
        self.cfgpath = os.path.join(self.tmp, "agent.json")
        conf = {"roots": [self.root], "db": os.path.join(self.tmp, "a.db"), "quarantine": os.path.join(self.tmp, "q"),
                "clamd": self.clamd.address, "socket": os.path.join(self.tmp, "a.sock"), "token_file": os.path.join(self.tmp, "token"),
                "realtime": False, "dpkg_info": os.path.join(self.tmp, "no-dpkg")}
        with open(self.cfgpath, "w") as f:
            json.dump(conf, f)
        with open(conf["token_file"], "w") as f:
            f.write(TOKEN)
        self.cfg = load_config(self.cfgpath)

    def tearDown(self):
        self.clamd.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(list(args) + ["--config", self.cfgpath])
        return code, out.getvalue(), err.getvalue()

    def test_the_service_keeps_the_database_to_itself(self):
        s = Store(self.cfg["db"], exclusive=True)
        try:
            self.assertFalse(os.path.exists(self.cfg["db"] + "-shm"), "no shared -shm file to be truncated under it")
            other = sqlite3.connect(self.cfg["db"], timeout=0.2)
            with self.assertRaises(sqlite3.OperationalError):
                other.execute("SELECT COUNT(*) FROM draco_files").fetchone()
            other.close()
            s.event("still-writes", {})
            self.assertEqual(0, s.verify_events()["broken"])
        finally:
            s.close()

    def test_the_command_line_goes_through_the_running_service(self):
        bad = os.path.join(self.root, "x.php")
        with open(bad, "wb") as f:
            f.write(eicar())
        agent = Agent(self.cfg, exclusive=True)
        servers = serve(agent, TOKEN, self.cfg["socket"])
        stop = threading.Event()

        def loop():  # what run_service does for API scans
            while not stop.is_set():
                agent.process_scans()
                stop.wait(0.2)
        t = threading.Thread(target=loop, daemon=True)
        t.start()
        try:
            code, out, err = self.run_cli("scan")
            self.assertIn("through the running service", err)
            self.assertEqual(1, code, out + err)
            code, out, err = self.run_cli("status", "--json")
            self.assertEqual(0, code)
            self.assertEqual(1, json.loads(out)["threatsDetected"])
            code, out, err = self.run_cli("quarantine", "add", bad, "--by", "ana")
            self.assertEqual(0, code, err)
            self.assertEqual("quarantined", json.loads(out)["state"])
            self.assertFalse(os.path.exists(bad))
            code, out, _ = self.run_cli("verify")
            self.assertEqual(0, code)
        finally:
            stop.set()
            t.join(2)
            for s in servers:
                s.shutdown()
                s.server_close()
            agent.store.close()

    def test_without_the_service_the_command_line_opens_the_database(self):
        with open(os.path.join(self.root, "a.txt"), "w") as f:
            f.write("ok")
        code, out, err = self.run_cli("scan")
        self.assertNotIn("through the running service", err)
        self.assertEqual(0, code, out + err)
        self.assertIn("scanned 1", out)


if __name__ == "__main__":
    unittest.main()
