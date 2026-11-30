"""Uploads through ClamAV (docs/adr/0008): the client, the multipart reader, the engine and both adapters,
against a stand-in clamd (fake_clamd.py). The same cases as tests/unit/ClamTest.php and the Laravel tests."""
import asyncio
import hashlib
import io
import json
import os
import re
import socket
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout

sys.path.insert(0, os.path.dirname(__file__))

from fake_clamd import MARKER, FakeClamd, eicar  # noqa: E402

from draco_insomnis import Gatekeeper, MemoryStore, open_sealed  # noqa: E402
from draco_insomnis import clam as clam_mod  # noqa: E402
from draco_insomnis import uploads  # noqa: E402
from draco_insomnis.asgi import DracoASGI  # noqa: E402
from draco_insomnis.clam import Clam, address_of, parse_version, verdict  # noqa: E402
from draco_insomnis.request import DracoRequest  # noqa: E402
from draco_insomnis.wsgi import DracoWSGI  # noqa: E402

UA = "Mozilla/5.0 Chrome/131.0"
SHELL = b"<?php /* " + MARKER + b" */ echo 1;\n"


def multipart(fields, boundary="----DracoBoundary7MA4YWxkTrZu0gW"):
    """fields: (name, filename or None, bytes) → (content-type, body)."""
    out = b""
    for name, filename, data in fields:
        out += b"--" + boundary.encode() + b"\r\n"
        if filename is None:
            out += b'Content-Disposition: form-data; name="' + name.encode() + b'"\r\n\r\n'
        else:
            out += (b'Content-Disposition: form-data; name="' + name.encode() + b'"; filename="' + filename.encode()
                    + b'"\r\nContent-Type: application/octet-stream\r\n\r\n')
        out += data + b"\r\n"
    out += b"--" + boundary.encode() + b"--\r\n"
    return "multipart/form-data; boundary=" + boundary, out


def free_tcp():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return "tcp://127.0.0.1:%d" % port


class ClientTest(unittest.TestCase):
    def test_addresses(self):
        self.assertEqual(address_of("/run/clamav/clamd.ctl"), "unix:///run/clamav/clamd.ctl")
        self.assertEqual(address_of("unix:///run/x.sock"), "unix:///run/x.sock")
        self.assertEqual(address_of("tcp://clamd:3310"), "tcp://clamd:3310")
        self.assertEqual(address_of("127.0.0.1:3310"), "tcp://127.0.0.1:3310")
        self.assertEqual(address_of("[::1]:3310"), "tcp://[::1]:3310")
        self.assertEqual(address_of("clamd"), "")
        self.assertEqual(address_of("http://x:1/y"), "")

    def test_verdicts(self):
        self.assertEqual(verdict("stream: OK").status, "clean")
        v = verdict("stream: Win.Test.EICAR_HDB-1 FOUND")
        self.assertEqual((v.status, v.signature), ("infected", "Win.Test.EICAR_HDB-1"))
        self.assertEqual(verdict("INSTREAM size limit exceeded. ERROR").status, "skipped")
        self.assertEqual(verdict("Can't allocate memory ERROR").detail, "Can't allocate memory")
        self.assertEqual(verdict("").detail, "no answer in time")

    def test_version_without_weekday(self):
        v = parse_version("ClamAV 1.4.3/27843/Sun Nov 30 08:23:01 2026")  # wrong weekday: the date still counts
        self.assertEqual((v["engine"], v["signatures"]), ("1.4.3", "27843"))
        self.assertEqual(time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(v["date"])), "2026-11-30 08:23:01")
        self.assertEqual(parse_version("ClamAV 1.5.4")["date"], 0)
        self.assertIsNone(parse_version("COMMAND UNAVAILABLE"))

    def test_talks_to_clamd(self):
        with FakeClamd() as d:
            c = Clam(d.address)
            self.assertTrue(c.ping())
            self.assertEqual(c.version()["engine"], "1.4.3")
            self.assertEqual(c.scan_bytes(b"hello").status, "clean")
            self.assertEqual(c.scan_bytes(eicar()).signature, "Win.Test.EICAR_HDB-1")
            # Several chunks of 64 KB, the marker in the last one.
            big = b"a" * 200_000 + SHELL
            self.assertEqual(c.scan_bytes(big).status, "infected")
            self.assertEqual(d.streams[-1], big)

    def test_version_switched_off_uses_versioncommands(self):
        with FakeClamd(no_version=True) as d:
            self.assertEqual(Clam(d.address).version()["engine"], "1.5.4")

    def test_unix_socket(self):
        path = os.path.join(tempfile.mkdtemp(), "clamd.ctl")
        with FakeClamd(unix_path=path) as d:
            self.assertEqual(Clam(path).scan_bytes(SHELL).status, "infected")
            self.assertEqual(d.address, "unix://" + path)

    def test_fails_softly(self):
        self.assertEqual(Clam(free_tcp(), timeout=1).scan_bytes(b"x").detail, "clamd does not answer")
        none = Clam("x")  # not an address: as if there were no clamd
        self.assertEqual(none.scan_bytes(b"x").detail, "no clamd")
        self.assertFalse(none.ping())
        with FakeClamd(silent=True) as d:
            t = time.monotonic()
            self.assertEqual(Clam(d.address, timeout=1).scan_bytes(b"x").detail, "no answer in time")
            self.assertLess(time.monotonic() - t, 5)

    def test_size_limits(self):
        with FakeClamd(limit=1000) as d:
            self.assertEqual(Clam(d.address).scan_bytes(b"x" * 5000).status, "skipped")
            c = Clam(d.address, max_bytes=100)
            self.assertEqual(c.scan_bytes(b"x" * 500).detail, "larger than 100 bytes")
            self.assertEqual(c.scan_stream(io.BytesIO(b"x"), 500).status, "skipped")

    def test_scan_file_and_tree(self):
        root = tempfile.mkdtemp()
        os.makedirs(os.path.join(root, "inc"))
        with open(os.path.join(root, "readme.txt"), "wb") as f:
            f.write(b"harmless")
        with open(os.path.join(root, "inc", "x.php"), "wb") as f:
            f.write(SHELL)
        os.symlink("/etc/passwd", os.path.join(root, "link"))
        with FakeClamd() as d:
            c = Clam(d.address)
            self.assertEqual(c.scan_file(os.path.join(root, "link")).status, "skipped")
            res = clam_mod.scan_tree(c, root)
            self.assertEqual(res["scanned"], 2)
            self.assertEqual([i["path"] for i in res["infected"]], [os.path.join(root, "inc", "x.php")])
            self.assertEqual(res["skipped"], 1)
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(clam_mod.main(["scan", root, "--json", "--socket", d.address]), 1)
            self.assertEqual(len(json.loads(out.getvalue())["infected"]), 1)
            with redirect_stdout(io.StringIO()):
                self.assertEqual(clam_mod.main(["scan", os.path.join(root, "inc"), "--socket", d.address]), 1)
                os.unlink(os.path.join(root, "inc", "x.php"))
                self.assertEqual(clam_mod.main(["scan", root, "--socket", d.address]), 0)
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(clam_mod.main(["--socket", d.address]), 0)
            self.assertIn("engine: ClamAV 1.4.3", out.getvalue())
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(clam_mod.main(["scan", root, "--socket", free_tcp()]), 2)

    def test_status_warns_on_old_signatures(self):
        with FakeClamd() as d:
            lines = clam_mod.status(Clam(d.address), now=parse_version("ClamAV 1/1/Mon Dec 07 09:00:00 2026")["date"])
        self.assertIn("7 days old: is freshclam running?", lines[-1])


class MultipartTest(unittest.TestCase):
    def parts(self, kind, body):
        f = io.BytesIO(body)
        return [(p.field, p.name, f.getvalue()[p.start:p.start + p.size]) for p in uploads.file_parts(f, uploads.boundary_of(kind))]

    def test_files_and_fields(self):
        kind, body = multipart([("title", None, b"hello"), ("docs[]", "a.txt", b"one\r\n--not-it\r\n"),
                                ("docs[]", "C:\\Users\\x\\b.php", SHELL), ("empty", "", b"")])
        self.assertEqual(self.parts(kind, body), [("docs[]", "a.txt", b"one\r\n--not-it\r\n"), ("docs[]", "b.php", SHELL)])

    def test_quoted_boundary_preamble_and_block_edges(self):
        boundary = "x" * 60
        kind, body = multipart([("f", "big.bin", b"z" * 200_000 + SHELL)], boundary)
        body = b"preamble that browsers never send\r\n" + body
        self.assertEqual(self.parts('multipart/form-data; boundary="' + boundary + '"', body)[0][2], b"z" * 200_000 + SHELL)
        # A delimiter that crosses two 64 KB blocks is found.
        for pad in (65536 - 70, 65536 - 40, 65536 - 2):
            kind, body = multipart([("a", "a.bin", b"q" * pad), ("b", "b.bin", b"second")])
            self.assertEqual([p[2] for p in self.parts(kind, body)], [b"q" * pad, b"second"])

    def test_not_multipart(self):
        self.assertIsNone(uploads.boundary_of("application/json"))
        self.assertIsNone(uploads.boundary_of("multipart/form-data"))
        self.assertEqual(uploads.boundary_of("Multipart/Form-Data; Boundary=AbC"), b"AbC")

    def test_filename_star(self):
        body = (b'--b\r\nContent-Disposition: form-data; name="f"; filename*=UTF-8\'\'na%C3%AFve.txt\r\n\r\nx\r\n--b--\r\n')
        self.assertEqual(self.parts("multipart/form-data; boundary=b", body)[0][1], "na%C3%AFve.txt")


def gate(mode, address, **kw):
    events = []
    g = Gatekeeper(clam={"mode": mode, "socket": address, "timeout": 2}, on_event=events.append, store=MemoryStore(), **kw)
    return g, events


def request(path="/upload"):
    return DracoRequest(method="POST", path=path, user_agent=UA, remote_addr="198.51.100.20")


class EngineTest(unittest.TestCase):
    def run_uploads(self, g, fields):
        kind, body = multipart(fields)
        return g.uploads(request(), io.BytesIO(body), g.upload_boundary("/upload", kind))

    def test_off_by_default(self):
        g = Gatekeeper()
        self.assertEqual(g.clam_mode, "off")
        self.assertIsNone(g.upload_boundary("/upload", multipart([("f", "a", b"x")])[0]))

    def test_log_and_block(self):
        with FakeClamd() as d:
            g, events = gate("log", d.address)
            self.assertIsNone(self.run_uploads(g, [("f", "eicar.txt", eicar())]))
            e = events[-1]
            self.assertEqual((e.endpoint, e.verdict, e.reasons), ("clam:upload", "doubtful", ["clam_Win.Test.EICAR_HDB-1"]))
            self.assertEqual(e.detail, "eicar.txt /upload")
            g, events = gate("block", d.address)
            answer = self.run_uploads(g, [("docs[]", "ok.txt", b"fine"), ("docs[]", "x.php", SHELL)])
            self.assertEqual((answer.status, answer.why), (403, "clam"))
            self.assertEqual(events[-1].verdict, "bot")
            status, _, html = g.render(answer)
            self.assertEqual(status, 403)
            self.assertIn("antivirus", html)
            self.assertNotIn("WebShell", html)
            self.assertIsNone(self.run_uploads(g, [("f", "ok.txt", b"fine")]))

    def test_review_form_on_the_page(self):
        with FakeClamd() as d:
            g, _ = gate("block", d.address, review={"secret": "a" * 20})
            answer = self.run_uploads(g, [("f", "x.php", SHELL)])
            html = g.render(answer)[2]
            self.assertIn("<form", html)
            self.assertIn("what you were sending", html)
            fields = dict(re.findall(r'<input type="hidden" name="([a-z_]+)" value="([^"]*)">', html))
            self.assertEqual(open_sealed("a" * 20, "198.51.100.20", fields["draco_ts"], fields["draco_rule"]), "clam")

    def test_admins_scanned_except_paths_not(self):
        with FakeClamd() as d:
            g, _ = gate("block", d.address, admin_ips=["198.51.100.20"], except_paths=["/hooks"])
            self.assertIsNotNone(self.run_uploads(g, [("f", "x.php", SHELL)]))
            self.assertIsNone(g.upload_boundary("/hooks/github", multipart([("f", "a", b"x")])[0]))

    def test_fails_open(self):
        g, events = gate("block", free_tcp())
        self.assertIsNone(self.run_uploads(g, [("f", "x.php", SHELL)]))
        self.assertEqual((events[-1].endpoint, events[-1].verdict), ("clam:error", "error"))
        self.run_uploads(g, [("f", "x.php", SHELL)])
        self.assertEqual(len([e for e in events if e.endpoint == "clam:error"]), 1, "once an hour")
        g, events = gate("block", "x")  # no clamd at all: nothing written down
        self.assertIsNone(self.run_uploads(g, [("f", "x.php", SHELL)]))
        self.assertEqual(events, [])

    def test_at_most_twenty_files(self):
        with FakeClamd() as d:
            g, _ = gate("block", d.address)
            fields = [("f[]", "%d.txt" % i, b"fine") for i in range(20)] + [("f[]", "late.php", SHELL)]
            self.assertIsNone(self.run_uploads(g, fields))
            self.assertEqual(len(d.streams), 20)


async def _asgi_app(scope, receive, send):
    body = b""
    while True:
        m = await receive()
        body += m.get("body", b"")
        if not m.get("more_body"):
            break
    await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/plain")]})
    await send({"type": "http.response.body", "body": b"got %d %s" % (len(body), hashlib.sha256(body).hexdigest().encode())})


def asgi_call(app, kind, body, chunk=50_000, length=True, path="/upload"):
    pieces = [body[i:i + chunk] for i in range(0, len(body), chunk)] or [b""]
    messages = [{"type": "http.request", "body": p, "more_body": i < len(pieces) - 1} for i, p in enumerate(pieces)]
    headers = [(b"content-type", kind.encode()), (b"user-agent", UA.encode())]
    if length:
        headers.append((b"content-length", str(len(body)).encode()))
    scope = {"type": "http", "method": "POST", "path": path, "raw_path": path.encode(), "query_string": b"",
             "headers": headers, "client": ("198.51.100.20", 5000), "scheme": "http"}
    out = {}

    async def receive():
        return messages.pop(0) if messages else {"type": "http.disconnect"}

    async def send(m):
        if m["type"] == "http.response.start":
            out["status"] = m["status"]
        else:
            out["body"] = out.get("body", b"") + m.get("body", b"")

    asyncio.run(app(scope, receive, send))
    return out["status"], out["body"].decode("utf-8", "replace")


class AdaptersTest(unittest.TestCase):
    def test_asgi(self):
        with FakeClamd() as d:
            app = DracoASGI(_asgi_app, clam={"mode": "block", "socket": d.address})
            kind, body = multipart([("note", None, b"hi"), ("f", "big.bin", b"k" * 300_000)])
            status, text = asgi_call(app, kind, body)
            self.assertEqual(status, 200)
            self.assertEqual(text, "got %d %s" % (len(body), hashlib.sha256(body).hexdigest()), "the app gets the same bytes")
            kind, body = multipart([("f", "x.php", SHELL)])
            self.assertEqual(asgi_call(app, kind, body)[0], 403)
            self.assertEqual(asgi_call(app, kind, body, chunk=7, length=False)[0], 403, "chunked, no Content-Length")
            # Over max_body: handed on unscanned and whole.
            small = DracoASGI(_asgi_app, clam={"mode": "block", "socket": d.address, "max_body": 1000})
            kind, body = multipart([("f", "x.php", SHELL + b"p" * 5000)])
            status, text = asgi_call(small, kind, body, chunk=300, length=False)
            self.assertEqual((status, text.split()[1]), (200, str(len(body))))
            self.assertEqual(asgi_call(small, kind, body)[0], 200)
        # clamd gone: fails open, the app still gets everything.
        app = DracoASGI(_asgi_app, clam={"mode": "block", "socket": free_tcp(), "timeout": 1})
        kind, body = multipart([("f", "x.php", SHELL)])
        self.assertEqual(asgi_call(app, kind, body), (200, "got %d %s" % (len(body), hashlib.sha256(body).hexdigest())))

    def test_wsgi(self):
        def app(environ, start_response):
            body = environ["wsgi.input"].read(int(environ.get("CONTENT_LENGTH") or 0))
            start_response("200 OK", [("Content-Type", "text/plain")])
            return [b"got %d %s" % (len(body), hashlib.sha256(body).hexdigest().encode())]

        def call(wrapped, kind, body):
            got = {}
            environ = {"REQUEST_METHOD": "POST", "PATH_INFO": "/upload", "CONTENT_TYPE": kind, "CONTENT_LENGTH": str(len(body)),
                       "wsgi.input": io.BytesIO(body), "REMOTE_ADDR": "198.51.100.20", "HTTP_USER_AGENT": UA, "wsgi.url_scheme": "http"}
            result = wrapped(environ, lambda s, h, e=None: got.setdefault("status", s))
            text = b"".join(result).decode()
            if hasattr(result, "close"):
                result.close()  # as every WSGI server does
            return int(got["status"].split()[0]), text

        with FakeClamd() as d:
            wrapped = DracoWSGI(app, clam={"mode": "block", "socket": d.address})
            kind, body = multipart([("f", "big.bin", b"k" * 300_000)])
            self.assertEqual(call(wrapped, kind, body), (200, "got %d %s" % (len(body), hashlib.sha256(body).hexdigest())))
            kind, body = multipart([("f", "x.php", SHELL)])
            status, text = call(wrapped, kind, body)
            self.assertEqual(status, 403)
            self.assertNotIn("got", text)
            logged = DracoWSGI(app, clam={"mode": "log", "socket": d.address})
            self.assertEqual(call(logged, kind, body)[0], 200)
            self.assertEqual(logged.gate.events()[-1].endpoint, "clam:upload")


if __name__ == "__main__":
    unittest.main()
