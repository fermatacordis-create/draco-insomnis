"""The Python edition against a real clamd (docs/adr/0008): the image of tests/e2e/clamd, with its two test
signatures (EICAR and a PHP «web shell» marker). No framework needed: a plain ASGI and WSGI app.

    docker run -d --name clamd -p 127.0.0.1:3310:3310 draco-clamd:test
    PYTHONPATH=python/src python3 python/tests/e2e_clam.py tcp://127.0.0.1:3310
"""
import asyncio
import base64
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import zipfile

from draco_insomnis.asgi import DracoASGI
from draco_insomnis.clam import Clam
from draco_insomnis.wsgi import DracoWSGI

ADDRESS = sys.argv[1] if len(sys.argv) > 1 else "tcp://127.0.0.1:3310"
EICAR = base64.b64decode("WDVPIVAlQEFQWzRcUFpYNTQoUF4pN0NDKTd9JEVJQ0FSLVNUQU5EQVJELUFOVElWSVJVUy1URVNULUZJTEUhJEgrSCo=")
SHELL = b"<?php /* DRACO_TEST_WEB_SHELL_MARKER */ echo 1;\n"
fails = 0


def check(name, ok, extra=""):
    global fails
    print(("  OK   " if ok else "  FAIL ") + name + (f" ({extra})" if extra and not ok else ""))
    fails += 0 if ok else 1


def zipped():
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("plugin/readme.txt", "a harmless text\n")
        z.writestr("plugin/inc/x.php", SHELL)
    return b.getvalue()


def multipart(files):
    boundary = "----DracoRealClamd9f8e7d"
    out = b"--" + boundary.encode() + b'\r\nContent-Disposition: form-data; name="title"\r\n\r\nhello\r\n'
    for field, name, data in files:
        out += (b"--" + boundary.encode() + b'\r\nContent-Disposition: form-data; name="' + field.encode()
                + b'"; filename="' + name.encode() + b'"\r\nContent-Type: application/octet-stream\r\n\r\n' + data + b"\r\n")
    return "multipart/form-data; boundary=" + boundary, out + b"--" + boundary.encode() + b"--\r\n"


async def asgi_app(scope, receive, send):
    n = 0
    while True:
        m = await receive()
        n += len(m.get("body", b""))
        if not m.get("more_body"):
            break
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": b"app got %d bytes" % n})


def asgi(app, files):
    kind, body = multipart(files)
    msgs = [{"type": "http.request", "body": body[i:i + 65536], "more_body": i + 65536 < len(body)} for i in range(0, len(body), 65536)]
    scope = {"type": "http", "method": "POST", "path": "/upload", "query_string": b"", "client": ("198.51.100.7", 1),
             "headers": [(b"content-type", kind.encode()), (b"content-length", str(len(body)).encode()), (b"user-agent", b"Mozilla/5.0 Chrome/131.0")]}
    out = {}

    async def receive():
        return msgs.pop(0) if msgs else {"type": "http.disconnect"}

    async def send(m):
        out.setdefault("status", m.get("status"))
        out["body"] = out.get("body", b"") + m.get("body", b"")

    asyncio.run(app(scope, receive, send))
    return out["status"], out["body"].decode()


def wsgi(app, files):
    kind, body = multipart(files)
    got = {}
    env = {"REQUEST_METHOD": "POST", "PATH_INFO": "/upload", "CONTENT_TYPE": kind, "CONTENT_LENGTH": str(len(body)),
           "wsgi.input": io.BytesIO(body), "REMOTE_ADDR": "198.51.100.7", "HTTP_USER_AGENT": "Mozilla/5.0 Chrome/131.0"}
    res = app(env, lambda s, h, e=None: got.setdefault("s", s))
    text = b"".join(res).decode()
    getattr(res, "close", lambda: None)()
    return int(got["s"].split()[0]), text


def wsgi_app(environ, start_response):
    n = len(environ["wsgi.input"].read(int(environ.get("CONTENT_LENGTH") or 0)))
    start_response("200 OK", [])
    return [b"app got %d bytes" % n]


print(f"== clamd at {ADDRESS}")
c = Clam(ADDRESS)
for _ in range(60):
    if c.ping():
        break
    time.sleep(1)
check("clamd answers PING", c.ping())
v = c.version()
check("its engine is read", v is not None and v["engine"][:1].isdigit(), str(v))
check("EICAR is found", c.scan_bytes(EICAR).signature.startswith("Draco.Test.EICAR"), c.scan_bytes(EICAR).signature)
check("the web shell marker is found", c.scan_bytes(SHELL).signature.startswith("Draco.Test.WebShell"))
check("a web shell inside a ZIP is found", c.scan_bytes(zipped()).status == "infected")
check("a clean file is clean", c.scan_bytes(b"a harmless text\n" * 1000).status == "clean")

for label, call, wrap in (("ASGI", asgi, lambda o: DracoASGI(asgi_app, **o)), ("WSGI", wsgi, lambda o: DracoWSGI(wsgi_app, **o))):
    print(f"== {label}")
    events = []
    log = wrap({"clam": {"mode": "log", "socket": ADDRESS}, "on_event": events.append})
    s, t = call(log, [("f", "eicar.txt", EICAR)])
    check("log: the infected upload still reaches the app", s == 200 and "app got" in t, f"{s} {t[:80]}")
    check("log: written down", [(e.endpoint, e.verdict, e.reasons[0][:21]) for e in events] == [("clam:upload", "doubtful", "clam_Draco.Test.EICAR")], str(events))
    block = wrap({"clam": {"mode": "block", "socket": ADDRESS}})
    s, t = call(block, [("f", "eicar.txt", EICAR)])
    check("block: 403 before the app", s == 403 and "app got" not in t and "antivirus" in t, f"{s} {t[:80]}")
    s, _ = call(block, [("docs[]", "ok.txt", b"fine"), ("docs[]", "x.php", SHELL)])
    check("block: one bad file among several", s == 403)
    s, _ = call(block, [("f", "plugin.zip", zipped())])
    check("block: a web shell inside a ZIP", s == 403)
    big = b"z" * 3_000_000
    s, t = call(block, [("f", "big.bin", big)])
    check("block: a clean 3 MB upload passes whole", s == 200 and t.startswith("app got ") and int(t.split()[2]) > len(big), t[:80])

print("== python -m draco_insomnis.clam")
root = tempfile.mkdtemp()
os.makedirs(os.path.join(root, "inc"))
with open(os.path.join(root, "readme.txt"), "w") as f:
    f.write("harmless\n")
with open(os.path.join(root, "inc", "x.php"), "wb") as f:
    f.write(SHELL)
env = {**os.environ}
st = subprocess.run([sys.executable, "-m", "draco_insomnis.clam", "--socket", ADDRESS], capture_output=True, text=True, env=env)
print("     " + st.stdout.strip().replace("\n", "\n     "))
check("status finds clamd and its engine", st.returncode == 0 and "engine: ClamAV" in st.stdout)
sc = subprocess.run([sys.executable, "-m", "draco_insomnis.clam", "scan", root, "--json", "--socket", ADDRESS], capture_output=True, text=True, env=env)
res = json.loads(sc.stdout or "{}")
check("scan finds the web shell (exit 1) and moves nothing", sc.returncode == 1 and len(res.get("infected", [])) == 1
      and os.path.exists(os.path.join(root, "inc", "x.php")), sc.stdout + sc.stderr)

print()
print(f"{fails} check(s) failed" if fails else "all real-clamd checks passed")
sys.exit(1 if fails else 0)
