"""ASGI: FastAPI, Starlette, Django (ASGI), Quart, Litestar… A plain ASGI middleware, no dependency.

    from fastapi import FastAPI
    from draco_insomnis.asgi import DracoASGI

    app = FastAPI()
    app.add_middleware(DracoASGI, waf="block", headers=True)

The engine runs in a worker thread (it may ask the DNS to prove a search engine), so the event loop
never waits on it. If Draco itself fails, the request goes through.
"""
from __future__ import annotations

import asyncio
import json
from typing import Optional
from urllib.parse import parse_qsl

from .gatekeeper import Gatekeeper
from .net import CLOUDFLARE, contains
from .request import DracoRequest, remote, url_decode
from .uploads import spool
from .waf import flatten

MAX_BODY = 65536
BODY_CHUNK = 65536


def read_scope(scope: dict, body: Optional[bytes] = None) -> DracoRequest:
    headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
    raw_path = scope.get("raw_path")
    path = raw_path.decode("latin-1").split("?", 1)[0] if raw_path else scope.get("path", "/")
    raw_query = scope.get("query_string", b"").decode("latin-1")
    params = flatten(dict(parse_qsl(raw_query, keep_blank_values=True)))
    form = None
    if body:
        kind = headers.get("content-type", "").lower()
        try:
            text = body.decode("utf-8", "replace")
            if "json" in kind:
                data = json.loads(text)
                params += flatten(data, 200 - min(len(params), 200))
                if isinstance(data, dict):
                    form = {k: v for k, v in data.items() if isinstance(v, str)}
            else:
                pairs = dict(parse_qsl(text, keep_blank_values=True))
                params += flatten(pairs, 200 - min(len(params), 200))
                form = pairs
        except ValueError:
            params.append(body[:MAX_BODY].decode("utf-8", "replace"))
    client = scope.get("client") or ("", 0)
    r = DracoRequest(
        method=scope.get("method", "GET").upper(),
        path=url_decode(path.encode("latin-1").decode("utf-8", "replace") if raw_path else path),
        query=url_decode(raw_query, True),
        params=params,
        user_agent=headers.get("user-agent", ""),
        remote_addr=str(client[0] or ""),
        cf_connecting_ip=headers.get("cf-connecting-ip", ""),
        forwarded_for=headers.get("x-forwarded-for", ""),
        accept=headers.get("accept", ""),
        ajax=headers.get("x-requested-with", "").lower() == "xmlhttprequest",
        form=form,
    )
    # Cloudflare's country header, only when the connection really comes from Cloudflare.
    if contains(CLOUDFLARE, remote(r)):
        r.country = headers.get("cf-ipcountry", "")
    return r


class DracoASGI:
    def __init__(self, app, gate: Optional[Gatekeeper] = None, **options):
        self.app = app
        self.gate = gate if gate is not None else Gatekeeper(**options)

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        headers = {k.lower(): v for k, v in scope.get("headers", [])}
        kind = headers.get(b"content-type", b"").lower()
        length = headers.get(b"content-length", b"")
        body = b""
        replay = receive
        # Forms and JSON up to 64 KB are read once and handed on unchanged.
        if scope.get("method") in ("POST", "PUT", "PATCH") and (b"json" in kind or b"x-www-form-urlencoded" in kind) \
                and length.isdigit() and int(length) <= MAX_BODY:
            messages = []
            while True:
                message = await receive()
                messages.append(message)
                if message.get("type") != "http.request":
                    break
                body += message.get("body", b"")
                if not message.get("more_body", False):
                    break

            async def replay():
                return messages.pop(0) if messages else await receive()

        answer = None
        r = None
        try:
            r = read_scope(scope, body or None)
            answer = await asyncio.to_thread(self.gate.decide, r)
        except Exception:  # noqa: BLE001 - Draco failing never takes the site with it
            answer = None
        spooled = None
        if answer is None and r is not None:
            boundary = None
            try:
                if scope.get("method") in ("POST", "PUT", "PATCH"):
                    boundary = self.gate.upload_boundary(r.path, headers.get(b"content-type", b"").decode("latin-1"))
            except Exception:  # noqa: BLE001
                boundary = None
            if boundary is not None and (length == b"" or (length.isdigit() and int(length) <= self.gate.clam_max_body)):
                spooled, replay, complete = await _keep_body(receive, self.gate.clam_max_body)
                if complete:
                    try:
                        answer = await asyncio.to_thread(self.gate.uploads, r, spooled, boundary)
                    except Exception:  # noqa: BLE001
                        answer = None
                spooled.seek(0)
        if answer is not None:
            if spooled is not None:
                spooled.close()
            status, out_headers, text = self.gate.render(answer)
            await send({"type": "http.response.start", "status": status,
                        "headers": [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in out_headers.items()]})
            await send({"type": "http.response.body", "body": text.encode("utf-8")})
            return
        extra = self.gate.security_headers(scope.get("scheme") == "https")

        async def send_with_headers(message):
            if extra and message.get("type") == "http.response.start":
                have = {k.lower() for k, _ in message.get("headers", [])}
                message = {**message, "headers": [*message.get("headers", []),
                                                  *[(k.lower().encode(), v.encode()) for k, v in extra.items() if k.lower().encode() not in have]]}
            await send(message)

        try:
            await self.app(scope, replay, send_with_headers)
        finally:
            if spooled is not None:
                spooled.close()


async def _keep_body(receive, limit: int):
    """Reads a multipart body into a temporary file (uploads.spool), up to limit bytes. Returns the file,
    a receive() that hands the application the same messages, and whether the whole body is in the file
    (a body over the limit, or a visitor who left, is handed on as it is, unscanned)."""
    spooled = spool()
    size = 0
    finished = False
    after: list = []
    while True:
        message = await receive()
        if message.get("type") != "http.request":
            after.append(message)
            break
        chunk = message.get("body", b"")
        spooled.write(chunk)
        size += len(chunk)
        if not message.get("more_body", False):
            finished = True
            break
        if size > limit:
            break
    spooled.seek(0)
    state = {"sent": 0, "done": False}

    async def replay():
        if not state["done"]:
            spooled.seek(state["sent"])
            data = spooled.read(BODY_CHUNK)
            state["sent"] += len(data)
            last = state["sent"] >= size
            if last:
                state["done"] = True
            if data or (last and finished):
                return {"type": "http.request", "body": data, "more_body": not (last and finished)}
        if after:
            return after.pop(0)
        return await receive()

    return spooled, replay, finished
