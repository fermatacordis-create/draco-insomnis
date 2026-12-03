"""D8 (docs/adr/0013): an optional summary for the OPNV Hub, off by default.

When «hub_report» is on, the service posts to the Hub's fleet heartbeat (``POST <hub_url>/api/v1/fleet/heartbeat``,
the same endpoint the CMS connectors use, with the site's Bearer key) every «hub_interval_minutes»:

- the public summary of D7 (counts, states, engine and signature versions, titles of open alerts);
- for each infected file still on disk, only the signature's name and the file's SHA-256 (50 at most).

Never sent: a path, a file name, a command line, a file's contents. What the Hub answers is read only for its
status: commands it may return are ignored and counted (policies pushed from the Hub need their own ADR).

The key is read from «hub_key_file», which must not be readable by group or others. The request goes over HTTPS
with the system's certificates, and redirects are refused, so the key never goes to another address.
"""
from __future__ import annotations

import json
import os
import ssl
import stat
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Optional, Tuple

from .. import __version__

MAX_DETECTIONS = 50
HEARTBEAT_PATH = "/api/v1/fleet/heartbeat"


class HubConfigError(ValueError):
    pass


def check_url(url: str) -> str:
    """The Hub's base URL: https, or http only to this machine (tests)."""
    u = urllib.parse.urlsplit(url.strip())
    local = u.hostname in ("127.0.0.1", "localhost", "::1")
    if u.scheme != "https" and not (u.scheme == "http" and local):
        raise HubConfigError("hub_url must be https:// (http only to this machine)")
    if not u.hostname or u.username or u.password or u.query or u.fragment:
        raise HubConfigError("hub_url must be a plain base address, such as https://hub.example.com")
    return url.strip().rstrip("/")


def read_key(path: str) -> str:
    st = os.stat(path)
    if stat.S_IMODE(st.st_mode) & 0o077:
        raise HubConfigError("%s must not be readable by group or others (chmod 600)" % path)
    with open(path, encoding="utf-8") as f:
        key = f.read().strip()
    if len(key) < 16 or any(c.isspace() for c in key):
        raise HubConfigError("%s does not hold a usable key" % path)
    return key


def detections(agent) -> list:
    """Signature names and SHA-256 of the infected files still on disk; never their paths."""
    return [{"signature": r["signature"], "sha256": r["sha256"], "files": r["n"]}
            for r in agent.store.all("SELECT signature, sha256, COUNT(*) n FROM draco_files WHERE deleted = 0 AND scan_result = 'infected' "
                                     "GROUP BY signature, sha256 ORDER BY MAX(last_scan) DESC LIMIT ?", (MAX_DETECTIONS,))]


def payload(agent, site_id: str, now: Optional[int] = None) -> dict:
    from .core import public_summary
    pub = public_summary(agent, now)
    s = pub["summary"]
    errors = []
    if s.get("engineStatus") != "healthy":
        errors.append("engine degraded")
    try:
        load = round(os.getloadavg()[0], 2)
    except OSError:
        load = 0.0
    return {
        "site_id": site_id,
        "version": "draco-agent " + __version__,
        "load": load,
        "services": [{"name": "draco-agent", "status": s.get("engineStatus")}],
        "last_errors": errors,
        "meta": {"draco": dict(pub, detections=detections(agent))},
    }


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401 - urllib's hook
        raise urllib.error.HTTPError(req.full_url, code, "redirect refused: the key goes to the configured address only", headers, fp)


def send(url: str, key: str, body: dict, timeout: float = 20, context: Optional[ssl.SSLContext] = None) -> Tuple[int, dict]:
    """Posts the summary; returns the HTTP status and the parsed answer ({} when it is not JSON)."""
    data = json.dumps(body, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url + HEARTBEAT_PATH, data=data, method="POST", headers={
        "Content-Type": "application/json", "Accept": "application/json", "Authorization": "Bearer " + key,
        "User-Agent": "draco-agent/" + __version__})
    handlers = [_NoRedirect()]
    if url.startswith("https://"):
        handlers.append(urllib.request.HTTPSHandler(context=context or ssl.create_default_context()))
    opener = urllib.request.build_opener(*handlers)
    try:
        with opener.open(req, timeout=timeout) as r:
            status, raw = r.status, r.read(65536)
    except urllib.error.HTTPError as e:
        with e:
            status, raw = e.code, (e.read(65536) if e.fp else b"")
    try:
        answer = json.loads(raw.decode("utf-8")) if raw else {}
    except ValueError:
        answer = {}
    return status, answer if isinstance(answer, dict) else {}


class HubReporter:
    """Keeps the state the dashboard shows («hubReport»), and records only changes of state in the sealed record."""

    def __init__(self, agent):
        self.agent = agent
        cfg = agent.cfg
        self.enabled = bool(cfg["hub_report"])
        self.state = "off"
        self.last_at: Optional[int] = None
        self.ignored_commands = 0
        self.url = ""
        if self.enabled:
            self.url = check_url(cfg["hub_url"])
            if not cfg["hub_site_id"]:
                raise HubConfigError("hub_site_id is required when hub_report is on")
            self.state = "pending"

    def report(self, now: Optional[int] = None) -> str:
        if not self.enabled:
            return "off"
        before = self.state
        detail: dict = {}
        try:
            key = read_key(self.agent.cfg["hub_key_file"])
            status, answer = send(self.url, key, payload(self.agent, self.agent.cfg["hub_site_id"], now))
            ok = status == 200 and answer.get("status") == "ok"
            detail = {"http": status}
            commands = answer.get("commands")
            if isinstance(commands, list) and commands:
                self.ignored_commands += len(commands)
                self.agent.store.event("hub_commands_ignored", {"count": len(commands)})
        except (OSError, HubConfigError, ValueError) as e:
            ok = False
            detail = {"error": "%s: %s" % (type(e).__name__, str(e)[:200])}
        self.state = "ok" if ok else "failing"
        if ok:
            self.last_at = int(time.time()) if now is None else now
        if self.state != before:
            self.agent.store.event("hub_report", dict(detail, state=self.state))
        return self.state
