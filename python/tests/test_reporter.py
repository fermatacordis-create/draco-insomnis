"""D7/D8 on their own thread (docs/adr/0013): the summary file and the Hub report keep their clock while a long
pass holds the service's main loop (node-02, 3-dic: 24.545 rescans after new signatures, ~15 min with no summary
and no report)."""
import json
import os
import shutil
import tempfile
import time
import unittest

from draco_insomnis.agent import reporter as reporter_mod
from draco_insomnis.agent.core import Agent, load_config
from draco_insomnis.agent.reporter import Reporter

from fake_clamd import FakeClamd


class StubHub:
    def __init__(self, fail=False):
        self.enabled = True
        self.calls = 0
        self.fail = fail
        self.state = "pending"  # read by the summary (hubReport, hubLastReportAt)
        self.last_at = None

    def report(self):
        self.calls += 1
        if self.fail:
            raise RuntimeError("boom")
        return "ok"


class ReporterThread(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="draco-rep-")
        os.makedirs(os.path.join(self.tmp, "srv"))
        for i in range(20):
            with open(os.path.join(self.tmp, "srv", "f%d.txt" % i), "w") as f:
                f.write("clean %d\n" % i)
        self.clamd = FakeClamd()
        self.summary = os.path.join(self.tmp, "run", "draco-public", "summary.json")
        cfg = load_config(None)
        cfg.update({"roots": [os.path.join(self.tmp, "srv")], "db": os.path.join(self.tmp, "a.db"), "quarantine": os.path.join(self.tmp, "q"),
                    "clamd": self.clamd.address, "socket": "", "token_file": os.path.join(self.tmp, "t"), "realtime": False,
                    "dpkg_info": os.path.join(self.tmp, "no-dpkg"), "summary_file": self.summary})
        self.agent = Agent(cfg)
        self.reporter = None

    def tearDown(self):
        if self.reporter:
            self.reporter.stop()
        self.agent.store.close()
        self.clamd.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def busy_cycle(self, seconds):
        """A cycle whose queue takes `seconds`, like a rescan of every file after new signatures."""
        real = self.agent.queue.run

        def slow(*a, **k):
            out = real(*a, **k)
            time.sleep(seconds)
            return out
        self.agent.queue.run = slow
        try:
            return self.agent.cycle()
        finally:
            self.agent.queue.run = real

    def test_summary_is_rewritten_while_a_long_pass_holds_the_loop(self):
        writes = []  # (time, file written) for every summary written during the pass
        real = reporter_mod.write_summary

        def counted(agent, path):
            ok = real(agent, path)
            writes.append((time.monotonic(), ok))
            return ok
        reporter_mod.write_summary = counted
        try:
            self.reporter = Reporter(self.agent, summary_every=0.2)
            self.reporter.start()
            t0 = time.monotonic()
            self.busy_cycle(1.5)
            t1 = time.monotonic()
            self.reporter.stop()
        finally:
            reporter_mod.write_summary = real
        during = [ok for t, ok in writes if t0 < t < t1]
        self.assertGreaterEqual(len(during), 3, "the summary waited for the pass")
        self.assertTrue(all(during))
        self.assertTrue(os.path.exists(self.summary))

    def test_hub_reports_while_a_long_pass_holds_the_loop(self):
        self.agent.hub = StubHub()
        self.reporter = Reporter(self.agent, summary_every=60, first_hub_after=0.1, hub_every=0.3)
        self.reporter.start()
        self.busy_cycle(1.5)
        self.assertGreaterEqual(self.agent.hub.calls, 3)

    def test_first_hub_report_waits_for_the_service_to_settle(self):
        self.agent.hub = StubHub()
        r = Reporter(self.agent, first_hub_after=60)
        r.tick()
        self.assertEqual(0, self.agent.hub.calls)
        r.tick(time.time() + 61)
        self.assertEqual(1, self.agent.hub.calls)
        r.tick()  # next one only after hub_interval_minutes
        self.assertEqual(1, self.agent.hub.calls)
        self.assertEqual(15 * 60, r.hub_every)

    def test_errors_go_to_the_record_and_the_thread_keeps_going(self):
        self.agent.hub = StubHub(fail=True)
        self.reporter = Reporter(self.agent, summary_every=0.1, first_hub_after=0, hub_every=0.1)
        self.reporter.start()
        time.sleep(0.6)
        self.assertGreaterEqual(self.agent.hub.calls, 3)
        errors = self.agent.store.all("SELECT data FROM draco_events WHERE kind = 'hub_error'")
        self.assertTrue(errors)
        self.assertIn("boom", json.loads(errors[0]["data"])["error"])
        self.assertTrue(os.path.exists(self.summary), "a failing report must not stop the summary")
        self.assertEqual([], self.agent.store.all("SELECT data FROM draco_events WHERE kind = 'summary_error'"))

    def test_no_thread_when_there_is_nothing_to_do(self):
        self.agent.cfg["summary_file"] = ""
        r = Reporter(self.agent)
        self.assertFalse(self.agent.hub.enabled)
        r.start()
        self.assertIsNone(r._thread)
        r.stop()

    def test_stop_ends_the_thread(self):
        self.reporter = Reporter(self.agent, summary_every=0.1)
        self.reporter.start()
        t = self.reporter._thread
        self.reporter.stop(timeout=5)
        self.assertFalse(t.is_alive())


if __name__ == "__main__":
    unittest.main()
