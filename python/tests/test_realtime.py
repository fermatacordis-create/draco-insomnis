"""Draco Agent D3, real time (docs/adr/0013): the event parsers, and files written under watched folders
scanned at once. inotify runs unprivileged; fanotify needs root (tests/e2e_realtime.py runs it under sudo in CI)."""
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import unittest

from draco_insomnis.agent import CRITICAL
from draco_insomnis.agent.core import Agent, load_config
from draco_insomnis.agent.realtime import (FAN_CLOSE_WRITE, FAN_Q_OVERFLOW, IN_CLOSE_WRITE, IN_ISDIR, Watcher, parse_fanotify,
                                           parse_inotify, wait_for)

from fake_clamd import FakeClamd, eicar


class Parsers(unittest.TestCase):
    def test_fanotify_events(self):
        ev = lambda mask, fd, pid: struct.pack("=IBBHQii", 24, 3, 0, 24, mask, fd, pid)  # noqa: E731
        buf = ev(FAN_CLOSE_WRITE, 7, 100) + ev(FAN_Q_OVERFLOW, -1, 0)
        self.assertEqual([(FAN_CLOSE_WRITE, 7, 100), (FAN_Q_OVERFLOW, -1, 0)], parse_fanotify(buf))
        self.assertEqual([], parse_fanotify(struct.pack("=IBBHQii", 24, 2, 0, 24, 8, 7, 1)), "an unknown version is not read")
        self.assertEqual([(FAN_CLOSE_WRITE, 7, 100)], parse_fanotify(buf[:30]), "a cut event is left out")

    def test_inotify_events(self):
        name = b"a.php\0\0\0"
        buf = struct.pack("=iIII", 3, IN_CLOSE_WRITE, 0, len(name)) + name + struct.pack("=iIII", 4, IN_ISDIR | 0x100, 0, 8) + b"new\0\0\0\0\0"
        self.assertEqual([(3, IN_CLOSE_WRITE, "a.php"), (4, IN_ISDIR | 0x100, "new")], parse_inotify(buf))


class RealTime(unittest.TestCase):
    backend = "inotify"

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="draco-rt-")
        self.root = os.path.join(self.tmp, "srv")
        self.uploads = os.path.join(self.root, "uploads")
        os.makedirs(os.path.join(self.uploads, "node_modules"))
        self.clamd = FakeClamd()
        cfg = load_config(None)
        cfg.update({"roots": [self.root], "critical": [self.uploads], "db": os.path.join(self.tmp, "a.db"), "quarantine": os.path.join(self.tmp, "q"),
                    "clamd": self.clamd.address, "socket": "", "token_file": os.path.join(self.tmp, "t"), "realtime_backend": self.backend, "dpkg_info": os.path.join(self.tmp, "no-dpkg")})
        self.cfg = cfg
        self.agent = Agent(cfg)

    def tearDown(self):
        self.agent.stop_realtime()
        self.agent.store.close()
        self.clamd.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    @staticmethod
    def put(path, data):
        """Written by another process, as an intruder would: the watcher ignores the agent's own writes."""
        subprocess.run([sys.executable, "-c", "import sys; open(sys.argv[1], 'wb').write(sys.stdin.buffer.read())", path],
                       input=data if isinstance(data, bytes) else data.encode(), check=True)

    def result(self, path):
        r = self.agent.store.one("SELECT scan_result FROM draco_files WHERE path = ?", (path,))
        return r["scan_result"] if r else None

    def start(self):
        backend = self.agent.start_realtime()
        if backend != self.backend:
            self.skipTest("%s not available here (%s)" % (self.backend, self.agent.watcher.error if self.agent.watcher else "off"))

    def test_a_written_file_is_scanned_at_once(self):
        self.start()
        bad = os.path.join(self.uploads, "shell.php")
        t0 = time.monotonic()
        self.put(bad, eicar())
        self.assertTrue(wait_for(lambda: self.result(bad) == "infected", 10), "scanned as infected within 10 s")
        self.assertLess(time.monotonic() - t0, 10)
        self.assertEqual(1, self.agent.store.one("SELECT COUNT(*) n FROM draco_events WHERE kind = 'detection'")["n"])
        s = self.agent.summary()
        if self.backend == "fanotify":
            self.assertEqual("filesystem", self.agent.watcher.marks[0], "a filesystem mark sees writes from every mount namespace")
        self.assertTrue(s["realtime"])
        self.assertEqual(self.backend, s["realtimeBackend"])
        self.assertTrue(wait_for(lambda: self.agent.rt_stats["found"] == 1, 10), "counted once the worker's run ends: %r" % self.agent.rt_stats)
        self.assertTrue(os.path.exists(bad), "automatic quarantine is off")

    def test_new_folders_excluded_folders_and_the_limit(self):
        self.agent.cfg["realtime_max_per_minute"] = 2
        self.start()
        sub = os.path.join(self.uploads, "2026", "12")
        os.makedirs(sub)
        time.sleep(0.3)  # inotify: the new folder is watched once its own event arrives
        a = os.path.join(sub, "a.txt")
        self.put(a, "hello")
        self.assertTrue(wait_for(lambda: self.result(a) == "clean", 10), "a file in a folder made after the start")
        skipped = os.path.join(self.uploads, "node_modules", "x.js")
        self.put(skipped, "x")
        for i in range(4):
            self.put(os.path.join(self.uploads, "b%d.txt" % i), "b%d" % i)
        self.assertTrue(wait_for(lambda: self.agent.rt_stats["deferred"] >= 3, 10), "past the per-minute limit, files wait for the next pass: %r" % self.agent.rt_stats)
        self.assertIsNone(self.result(skipped), "excluded folders are not listed")

    def test_the_main_loop_and_the_worker_never_scan_the_same_item_twice(self):
        p = os.path.join(self.uploads, "c.txt")
        with open(p, "w") as f:
            f.write("c")
        self.agent.inventory.sync([p], queue=self.agent.queue)
        item = self.agent.queue.next()
        self.agent.store.run("UPDATE draco_scan_queue SET status = 'running' WHERE id = ?", (item["qid"],))
        out = self.agent.queue.run(self.agent.provider)
        self.assertEqual(0, out["scanned"], "an item another worker took is not taken again")


class RealTimeFanotify(RealTime):
    backend = "fanotify"

    def setUp(self):
        if os.geteuid() != 0:
            self.skipTest("fanotify needs root")
        super().setUp()


if __name__ == "__main__":
    unittest.main()
