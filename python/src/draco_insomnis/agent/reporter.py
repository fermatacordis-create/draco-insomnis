"""The summary file (D7) and the Hub report (D8) on their own thread (docs/adr/0013).

The service's main loop can stay busy for minutes: the first inventory of a machine, or the rescan of every file
after new signatures (24.545 files on node-02 after one update). While it was busy, the summary file and the
Hub report waited too, so the console and the Hub showed old numbers exactly when something was happening.
Here they keep their own clock. The store has its own lock, and the API already reads the summary from other
threads, so reading it from here is safe.
"""
from __future__ import annotations

import threading
import time
from typing import Optional

from .core import write_summary


class Reporter:
    def __init__(self, agent, summary_every: float = 60.0, first_hub_after: float = 60.0, hub_every: Optional[float] = None):
        self.agent = agent
        self.summary_every = summary_every
        self.hub_every = hub_every if hub_every is not None else max(5, agent.cfg["hub_interval_minutes"]) * 60
        self.next_summary = 0.0
        self.next_hub = time.time() + first_hub_after  # the first report after the service has settled
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def tick(self, now: Optional[float] = None) -> None:
        """Does whatever is due. Errors go to the record; the thread keeps going."""
        now = time.time() if now is None else now
        cfg = self.agent.cfg
        if cfg["summary_file"] and now >= self.next_summary:
            try:
                write_summary(self.agent, cfg["summary_file"])
            except Exception as e:  # noqa: BLE001
                self.agent.store.event("summary_error", {"error": "%s: %s" % (type(e).__name__, str(e)[:200])})
            self.next_summary = time.time() + self.summary_every
        if self.agent.hub.enabled and now >= self.next_hub:
            try:
                self.agent.hub.report()
            except Exception as e:  # noqa: BLE001
                self.agent.store.event("hub_error", {"error": "%s: %s" % (type(e).__name__, str(e)[:200])})
            self.next_hub = time.time() + self.hub_every

    def _run(self) -> None:
        while not self._stop.is_set():
            self.tick()
            wait = min(self.next_summary if self.agent.cfg["summary_file"] else float("inf"),
                       self.next_hub if self.agent.hub.enabled else float("inf")) - time.time()
            self._stop.wait(min(max(wait, 0.05), 5.0))

    def start(self) -> None:
        if not self.agent.cfg["summary_file"] and not self.agent.hub.enabled:
            return
        self._thread = threading.Thread(target=self._run, name="draco-reporter", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 30) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout)
            self._thread = None
