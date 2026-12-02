"""The agent's local API (docs/adr/0013), described by openapi.json next to this file.

It listens on a unix socket (and, if set, on 127.0.0.1 only) and every call needs the token
(Authorization: Bearer <token>). Every error has one shape: code, message, details, requestId.
"""
from __future__ import annotations

import binascii
import hmac
import json
import os
import re
import socket
import socketserver
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Optional

from .core import Agent, EngineUnavailable
from .quarantine import QuarantineError
from .store import new_id

MAX_BODY = 40 * 1024 * 1024  # a 25 MB stream in base64, plus its JSON
QUARANTINE_STATUS = {"missing": 404, "already_done": 409, "path_taken": 409, "changed_since_scan": 409,
                     "not_a_regular_file": 400, "confirmation_required": 400}


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str, details: Optional[dict] = None):
        super().__init__(message)
        self.status, self.code, self.details = status, code, details or {}


def read_token(path: str, create: bool = True) -> str:
    """The API token, made (0600) the first time when create is true."""
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            return f.read().strip()
    if not create:
        return ""
    os.makedirs(os.path.dirname(os.path.abspath(path)), mode=0o700, exist_ok=True)
    token = binascii.hexlify(os.urandom(32)).decode()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(token + "\n")
    return token


def make_handler(agent: Agent, token: str, wake: Optional[threading.Event] = None):
    routes = [
        ("POST", re.compile(r"^/api/v1/scans$"), "create_scan"),
        ("GET", re.compile(r"^/api/v1/scans/(?P<id>[A-Za-z0-9_]+)$"), "get_scan"),
        ("POST", re.compile(r"^/api/v1/inventory/files$"), "register_file"),
        ("GET", re.compile(r"^/api/v1/inventory/files/(?P<id>[A-Za-z0-9_]+)$"), "get_file"),
        ("GET", re.compile(r"^/api/v1/inventory/changed$"), "changed"),
        ("GET", re.compile(r"^/api/v1/quarantine$"), "list_quarantine"),
        ("POST", re.compile(r"^/api/v1/quarantine$"), "isolate"),
        ("POST", re.compile(r"^/api/v1/quarantine/(?P<id>[A-Za-z0-9_]+)/restore$"), "restore"),
        ("POST", re.compile(r"^/api/v1/quarantine/(?P<id>[A-Za-z0-9_]+)/purge$"), "purge"),
        ("GET", re.compile(r"^/api/v1/alerts$"), "alerts"),
        ("POST", re.compile(r"^/api/v1/alerts/(?P<id>[A-Za-z0-9_]+)/ack$"), "ack_alert"),
        ("POST", re.compile(r"^/api/v1/alerts/(?P<id>[A-Za-z0-9_]+)/stop$"), "stop_alert"),
        ("GET", re.compile(r"^/api/v1/risk$"), "top_risk"),
        ("GET", re.compile(r"^/api/v1/risk/(?P<id>[A-Za-z0-9_]+)$"), "risk"),
        ("GET", re.compile(r"^/api/v1/engine/status$"), "engine_status"),
        ("GET", re.compile(r"^/api/v1/dashboard/summary$"), "summary"),
        ("GET", re.compile(r"^/api/v1/events/verify$"), "verify"),
    ]

    class Handler(BaseHTTPRequestHandler):
        server_version = "DracoAgent"
        sys_version = ""

        def address_string(self) -> str:  # a unix socket has no client address
            return "local"

        def log_message(self, fmt, *args) -> None:  # the sealed record is the log; no access log on stderr
            return

        def do_GET(self) -> None:
            self._dispatch("GET")

        def do_POST(self) -> None:
            self._dispatch("POST")

        def _send(self, status: int, body: dict) -> None:
            data = json.dumps(body, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def _error(self, status: int, code: str, message: str, details: Optional[dict] = None) -> None:
            body = {"code": code, "message": message, "requestId": new_id("req_")}
            if details:
                body["details"] = details
            self._send(status, body)

        def _body(self) -> dict:
            n = int(self.headers.get("Content-Length") or 0)
            if n > MAX_BODY:
                raise ApiError(413, "BODY_TOO_LARGE", "The request body is too large.")
            raw = self.rfile.read(n) if n else b"{}"
            try:
                data = json.loads(raw.decode("utf-8") or "{}")
            except (ValueError, UnicodeDecodeError):
                raise ApiError(400, "INVALID_JSON", "The body is not valid JSON.")
            if not isinstance(data, dict):
                raise ApiError(400, "INVALID_REQUEST", "The body must be a JSON object.")
            return data

        def _dispatch(self, method: str) -> None:
            given = (self.headers.get("Authorization") or "")[7:] if (self.headers.get("Authorization") or "").startswith("Bearer ") else ""
            if not token or not hmac.compare_digest(given.encode(), token.encode()):
                return self._error(401, "UNAUTHORIZED", "A valid token is required (Authorization: Bearer <token>).")
            path = self.path.split("?", 1)[0]
            for m, rx, name in routes:
                hit = rx.match(path)
                if hit and m == method:
                    try:
                        status, body = getattr(self, "op_" + name)(**hit.groupdict())
                        return self._send(status, body)
                    except ApiError as e:
                        return self._error(e.status, e.code, str(e), e.details)
                    except EngineUnavailable as e:
                        return self._error(503, "ENGINE_UNAVAILABLE", "The antivirus engine does not answer.", {"detail": str(e)})
                    except QuarantineError as e:
                        return self._error(QUARANTINE_STATUS.get(e.code, 400), e.code.upper(), str(e))
                    except Exception as e:  # noqa: BLE001 - never a traceback to the client
                        agent.store.event("api_error", {"route": name, "error": type(e).__name__})
                        return self._error(500, "INTERNAL", "Internal error; see the agent's record.")
            if any(rx.match(path) for _, rx, _ in routes):
                return self._error(405, "METHOD_NOT_ALLOWED", "That method is not allowed here.")
            return self._error(404, "NOT_FOUND", "No such endpoint.")

        # ---- operations

        def op_create_scan(self):
            b = self._body()
            mode = b.get("mode", "file")
            if mode not in ("file", "directory", "stream"):
                raise ApiError(400, "INVALID_REQUEST", "mode must be file, directory or stream.")
            if mode == "stream":
                if not isinstance(b.get("content"), str):
                    raise ApiError(400, "INVALID_REQUEST", "A stream scan needs «content» in base64.")
                if len(b["content"]) * 3 // 4 > agent.cfg["max_stream_bytes"]:
                    raise ApiError(413, "BODY_TOO_LARGE", "The stream is larger than max_stream_bytes.")
                try:
                    return 202, agent.create_scan(str(b.get("target") or b.get("filename") or "stream"), "stream", b["content"], str(b.get("filename") or ""))
                except binascii.Error:
                    raise ApiError(400, "INVALID_REQUEST", "«content» is not valid base64.")
            target = b.get("target")
            if not isinstance(target, str) or not target.startswith("/"):
                raise ApiError(400, "INVALID_REQUEST", "«target» must be an absolute path.")
            if not agent.inside_roots(target):
                raise ApiError(403, "OUTSIDE_ROOTS", "The agent only scans inside its configured roots.", {"roots": agent.cfg["roots"]})
            if not os.path.lexists(target):
                raise ApiError(404, "TARGET_NOT_FOUND", "Nothing at that path.")
            if agent.provider.health() != "healthy":
                raise EngineUnavailable("clamd does not answer")
            scan = agent.create_scan(target, "directory" if os.path.isdir(target) else "file")
            if wake is not None:
                wake.set()
            return 202, scan

        def op_get_scan(self, id):
            s = agent.scan(id)
            if s is None:
                raise ApiError(404, "SCAN_NOT_FOUND", "Scan identifier not found.")
            return 200, s

        def op_register_file(self):
            b = self._body()
            path = b.get("path")
            if not isinstance(path, str) or not path.startswith("/"):
                raise ApiError(400, "INVALID_REQUEST", "«path» must be an absolute path.")
            if not agent.inside_roots(path):
                raise ApiError(403, "OUTSIDE_ROOTS", "The agent only lists files inside its configured roots.")
            f = agent.register(path)
            if f is None:
                raise ApiError(404, "TARGET_NOT_FOUND", "Not a regular file at that path.")
            return 201, f

        def op_get_file(self, id):
            f = agent.file(id)
            if f is None:
                raise ApiError(404, "FILE_NOT_FOUND", "File identifier not found.")
            return 200, f

        def op_changed(self):
            paths = agent.inventory.changed()
            return 200, {"count": len(paths), "paths": paths}

        def op_list_quarantine(self):
            return 200, {"items": agent.quarantine.list()}

        def op_isolate(self):
            b = self._body()
            if not isinstance(b.get("fileId"), str):
                raise ApiError(400, "INVALID_REQUEST", "«fileId» is required.")
            return 202, agent.quarantine.isolate(b["fileId"], str(b.get("requestedBy") or "api"), str(b.get("reason") or ""))

        def op_restore(self, id):
            b = self._body()
            by = b.get("approvedBy")
            if not isinstance(by, str) or not by.strip():
                raise ApiError(400, "APPROVAL_REQUIRED", "Restoring needs «approvedBy»: who approves it.")
            return 200, agent.quarantine.restore(id, by.strip())

        def op_purge(self, id):
            b = self._body()
            by = b.get("approvedBy")
            if not isinstance(by, str) or not by.strip():
                raise ApiError(400, "APPROVAL_REQUIRED", "Deleting for good needs «approvedBy» and «confirm».")
            return 200, agent.quarantine.purge(id, by.strip(), str(b.get("confirm") or ""))

        def op_risk(self, id):
            r = agent.risk(id)
            if r is None:
                raise ApiError(404, "FILE_NOT_FOUND", "File identifier not found.")
            return 200, r

        def op_alerts(self):
            q = self.path.split("?", 1)[1] if "?" in self.path else ""
            m = re.search(r"(?:^|&)status=(open|acknowledged|stopped|all)(?:&|$)", q)
            return 200, {"items": agent.alerts(m.group(1) if m else "open")}

        def op_ack_alert(self, id):
            by = self._body().get("approvedBy")
            if not isinstance(by, str) or not by.strip():
                raise ApiError(400, "APPROVAL_REQUIRED", "«approvedBy» is required: who looked at it.")
            a = agent.ack_alert(id, by.strip())
            if a is None:
                raise ApiError(404, "ALERT_NOT_OPEN", "No open alert with that id.")
            return 200, a

        def op_stop_alert(self, id):
            b = self._body()
            by = b.get("approvedBy")
            if not isinstance(by, str) or not by.strip():
                raise ApiError(400, "APPROVAL_REQUIRED", "Stopping a process needs «approvedBy» and the alert's id as «confirm».")
            code, a = agent.stop_alert_process(id, by.strip(), str(b.get("confirm") or ""))
            status = {"missing": 404, "confirmation_required": 400, "no_process": 409, "process_gone": 409}.get(code)
            if status:
                raise ApiError(status, code.upper(), {"missing": "No such alert.", "confirmation_required": "Send the alert's id again as «confirm».",
                                                      "no_process": "That alert is not about a process.",
                                                      "process_gone": "That process is no longer running (or the pid is another program now)."}[code])
            return 200, a

        def op_top_risk(self):
            q = self.path.split("?", 1)[1] if "?" in self.path else ""
            m = re.search(r"(?:^|&)limit=(\d{1,3})(?:&|$)", q)
            limit = max(1, min(100, int(m.group(1)))) if m else 20
            return 200, {"items": agent.top_risk(limit)}

        def op_engine_status(self):
            return 200, agent.engine_status()

        def op_summary(self):
            return 200, agent.summary()

        def op_verify(self):
            return 200, agent.store.verify_events()

    return Handler


class UnixHTTPServer(ThreadingHTTPServer):
    address_family = socket.AF_UNIX
    daemon_threads = True

    def server_bind(self) -> None:
        if os.path.exists(self.server_address):
            os.unlink(self.server_address)
        socketserver.TCPServer.server_bind(self)
        os.chmod(self.server_address, 0o660)
        self.server_name, self.server_port = "localhost", 0


def serve(agent: Agent, token: str, sock_path: str = "", listen: str = "", wake: Optional[threading.Event] = None) -> list:
    """Starts the API in background threads; returns the servers (call .shutdown() to stop)."""
    handler = make_handler(agent, token, wake)
    servers = []
    if sock_path:
        os.makedirs(os.path.dirname(os.path.abspath(sock_path)), mode=0o755, exist_ok=True)
        servers.append(UnixHTTPServer(sock_path, handler))
    if listen:
        host, port = listen.rsplit(":", 1)
        if host not in ("127.0.0.1", "::1", "localhost"):
            raise ValueError("the API only listens on this machine (127.0.0.1 or ::1)")
        s = ThreadingHTTPServer((host, int(port)), handler)
        s.daemon_threads = True
        servers.append(s)
    for s in servers:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    return servers
