"""WSGI: Flask, Django, Bottle, Pyramid… A plain WSGI middleware, no dependency.

    # Flask
    from draco_insomnis.wsgi import DracoWSGI
    app.wsgi_app = DracoWSGI(app.wsgi_app, waf="block")

    # Django (wsgi.py)
    application = DracoWSGI(get_wsgi_application(), waf="block")

If Draco itself fails, the request goes through.
"""
from __future__ import annotations

import io
from typing import Optional

from .asgi import MAX_BODY, read_scope
from .gatekeeper import Gatekeeper
from .uploads import spool


def _scope(environ: dict) -> dict:
    """The WSGI environ in the shape read_scope() reads."""
    headers = []
    for key, value in environ.items():
        if key.startswith("HTTP_"):
            headers.append((key[5:].replace("_", "-").lower().encode("latin-1"), str(value).encode("latin-1")))
    for key in ("CONTENT_TYPE", "CONTENT_LENGTH"):
        if environ.get(key):
            headers.append((key.replace("_", "-").lower().encode(), str(environ[key]).encode("latin-1")))
    # PEP 3333: PATH_INFO is the raw bytes read as latin-1; the script name comes first.
    path = (environ.get("SCRIPT_NAME", "") + environ.get("PATH_INFO", "")) or "/"
    return {
        "method": environ.get("REQUEST_METHOD", "GET"),
        "raw_path": path.encode("latin-1", "replace"),
        "query_string": environ.get("QUERY_STRING", "").encode("latin-1", "replace"),
        "headers": headers,
        "client": (environ.get("REMOTE_ADDR", ""), 0),
        "scheme": environ.get("wsgi.url_scheme", "http"),
    }


class DracoWSGI:
    def __init__(self, app, gate: Optional[Gatekeeper] = None, **options):
        self.app = app
        self.gate = gate if gate is not None else Gatekeeper(**options)

    def __call__(self, environ, start_response):
        answer = None
        r = None
        length = str(environ.get("CONTENT_LENGTH", "") or "")
        try:
            body = None
            kind = environ.get("CONTENT_TYPE", "").lower()
            if environ.get("REQUEST_METHOD") in ("POST", "PUT", "PATCH") and ("json" in kind or "x-www-form-urlencoded" in kind) \
                    and length.isdigit() and int(length) <= MAX_BODY:
                body = environ["wsgi.input"].read(int(length))
                # Handed on unchanged.
                environ["wsgi.input"] = io.BytesIO(body)
            r = read_scope(_scope(environ), body)
            answer = self.gate.decide(r)
        except Exception:  # noqa: BLE001 - Draco failing never takes the site with it
            answer = None
        spooled = None
        if answer is None and r is not None and environ.get("REQUEST_METHOD") in ("POST", "PUT", "PATCH"):
            answer, spooled = self._uploads(environ, r, length)
        if answer is not None:
            if spooled is not None:
                spooled.close()
            status, headers, text = self.gate.render(answer)
            reason = {200: "OK", 403: "Forbidden", 429: "Too Many Requests"}[status]
            start_response(f"{status} {reason}", list(headers.items()))
            return [text.encode("utf-8")]
        extra = self.gate.security_headers(environ.get("wsgi.url_scheme") == "https")
        if not extra:
            result = self.app(environ, start_response)
        else:
            def start_with_headers(status, headers, exc_info=None):
                have = {k.lower() for k, _ in headers}
                return start_response(status, [*headers, *[(k, v) for k, v in extra.items() if k.lower() not in have]], exc_info)

            result = self.app(environ, start_with_headers)
        return result if spooled is None else _Closing(result, spooled)

    def _uploads(self, environ, r, length: str):
        """A multipart body through clamd (docs/adr/0008): kept in a temporary file that the application
        then reads as wsgi.input. Only with a Content-Length up to clam max_body; fails open.
        Returns (answer or None, the temporary file or None)."""
        spooled = None
        try:
            boundary = self.gate.upload_boundary(r.path, environ.get("CONTENT_TYPE", ""))
            if boundary is None or not length.isdigit() or int(length) > self.gate.clam_max_body:
                return None, None
            left = int(length)
            source = environ["wsgi.input"]
            spooled = spool()
            while left > 0:
                chunk = source.read(min(65536, left))
                if not chunk:
                    break
                spooled.write(chunk)
                left -= len(chunk)
            spooled.seek(0)
            # The application reads the same bytes; the file is closed with the response.
            environ["wsgi.input"] = spooled
            if left > 0:
                return None, spooled
            answer = self.gate.uploads(r, spooled, boundary)
            spooled.seek(0)
            return answer, spooled
        except Exception:  # noqa: BLE001 - Draco failing never takes the site with it
            if spooled is not None:
                try:
                    spooled.seek(0)
                except Exception:  # noqa: BLE001
                    pass
            return None, spooled


class _Closing:
    """The application's response, which also closes the temporary body when the server closes it."""

    def __init__(self, result, spooled):
        self.result, self.spooled = result, spooled

    def __iter__(self):
        return iter(self.result)

    def close(self):
        try:
            if hasattr(self.result, "close"):
                self.result.close()
        finally:
            self.spooled.close()
