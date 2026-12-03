"""D7 (docs/adr/0013): the read-only summary for a dashboard holds counts, states and alert titles, never
a path or a command line, and is readable by everyone."""
import json
import os
import shutil
import stat
import tempfile
import unittest

from draco_insomnis.agent.core import Agent, load_config, public_summary, write_summary

from fake_clamd import FakeClamd, eicar


class SummaryFile(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="draco-sum-")
        self.root = os.path.join(self.tmp, "srv", "secret-client-name")
        os.makedirs(self.root)
        self.clamd = FakeClamd()
        cfg = load_config(None)
        cfg.update({"roots": [os.path.join(self.tmp, "srv")], "db": os.path.join(self.tmp, "a.db"), "quarantine": os.path.join(self.tmp, "q"),
                    "clamd": self.clamd.address, "socket": "", "token_file": os.path.join(self.tmp, "t"), "realtime": False,
                    "dpkg_info": os.path.join(self.tmp, "no-dpkg")})
        self.agent = Agent(cfg)

    def tearDown(self):
        self.agent.store.close()
        self.clamd.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_counts_states_and_titles_only(self):
        with open(os.path.join(self.root, "invoice.pdf.exe"), "wb") as f:
            f.write(eicar())
        self.agent.cycle()
        self.agent.raise_alert({"rule": "tmp_exec", "severity": "high", "title": "A program ran from a temporary folder",
                                "details": {"exe": "/tmp/.x/kworker", "cmdline": "kworker --pass hunter2", "pid": 1}})
        path = os.path.join(self.tmp, "run", "draco-public", "summary.json")
        self.assertTrue(write_summary(self.agent, path))
        self.assertEqual(0o644, stat.S_IMODE(os.stat(path).st_mode))
        self.assertEqual(0o755, stat.S_IMODE(os.stat(os.path.dirname(path)).st_mode), "a folder a dashboard mounts")
        folder_inode = os.stat(os.path.dirname(path)).st_ino
        self.assertTrue(write_summary(self.agent, path))
        self.assertEqual(folder_inode, os.stat(os.path.dirname(path)).st_ino, "the folder is kept, so a mount of it stays valid")
        raw = open(path, encoding="utf-8").read()
        d = json.loads(raw)
        self.assertEqual(1, d["schema"])
        self.assertEqual(1, d["summary"]["threatsDetected"])
        self.assertEqual(1, d["summary"]["openAlerts"])
        self.assertEqual(["rule", "severity", "title", "count", "firstAt", "lastAt"], list(d["openAlerts"][0]))
        for leak in ("secret-client-name", "invoice", "kworker", "hunter2", "/tmp/"):
            self.assertNotIn(leak, raw, "no paths, file names or command lines")
        self.assertFalse(os.path.exists(path + ".tmp"), "written through a temporary file and a rename")

    def test_nothing_written_without_a_path(self):
        self.assertFalse(write_summary(self.agent, ""))
        self.assertIn("summary", public_summary(self.agent))

    def test_never_beside_the_api_socket(self):
        run = os.path.join(self.tmp, "run", "draco")
        os.makedirs(run)
        open(os.path.join(run, "agent.sock"), "w").close()
        with self.assertRaises(ValueError):
            write_summary(self.agent, os.path.join(run, "summary.json"))


if __name__ == "__main__":
    unittest.main()
