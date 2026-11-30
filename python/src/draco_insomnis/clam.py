"""A client for clamd, the ClamAV daemon (docs/adr/0008): the same as src/Core/Clam.php.

Files are streamed to clamd (INSTREAM), so clamd needs no permission on the app's folders, and a clamd
in another container works too ("tcp://clamd:3310"). Nothing leaves the server. Draco never installs
ClamAV: with no clamd, every call says so ("error" / "no clamd") instead of failing.

From the command line (the same as the server edition's «draco clam» and «draco scan»):

    python -m draco_insomnis.clam                 # where clamd is, its engine, how old its signatures are
    python -m draco_insomnis.clam scan /srv/app   # every regular file through clamd; moves nothing
    python -m draco_insomnis.clam scan /srv/app --json --socket tcp://127.0.0.1:3310

Exit codes of «scan»: 0 nothing found, 1 something found, 2 no clamd.
"""
from __future__ import annotations

import calendar
import io
import json
import os
import re
import socket
import stat
import struct
import sys
import time
from dataclasses import asdict, dataclass
from typing import BinaryIO, Iterable, Optional

CLEAN = "clean"
INFECTED = "infected"
SKIPPED = "skipped"
ERROR = "error"

#: Where the packages put the socket: Debian/Ubuntu, then RHEL/Fedora, then the TCP default.
SOCKETS = (
    "/var/run/clamav/clamd.ctl",
    "/run/clamav/clamd.ctl",
    "/run/clamd.scan/clamd.sock",
    "/var/run/clamd.scan/clamd.sock",
    "tcp://127.0.0.1:3310",
)
#: clamd's own default StreamMaxLength is 25 MB: a larger stream is refused by clamd anyway.
MAX_BYTES = 25 * 1024 * 1024
CHUNK = 65536
#: Signatures older than this are worth a warning (freshclam updates them several times a day).
OLD_AFTER = 3 * 86400

_TCP = re.compile(r"^(?:[A-Za-z0-9.\-]+|\[[0-9a-fA-F:]+\]):\d{1,5}$")
_MONTHS = {m: i for i, m in enumerate(calendar.month_abbr) if m}


@dataclass
class ClamResult:
    #: "clean", "infected", "skipped" or "error".
    status: str
    #: The signature clamd named ("Win.Test.EICAR_HDB-1"), when infected.
    signature: str = ""
    #: Why it was skipped or failed ("no clamd", "larger than 25 MB"…).
    detail: str = ""

    def as_dict(self) -> dict:
        return asdict(self)


def address_of(sock: str) -> str:
    """A setting as an address: "unix:///path" or "tcp://host:port"; "" when it is neither."""
    sock = (sock or "").strip()
    if sock.startswith("unix://"):
        sock = sock[7:]
    if sock.startswith("/"):
        return "unix://" + sock
    if sock.startswith("tcp://"):
        sock = sock[6:]
    return "tcp://" + sock if _TCP.match(sock) else ""


def parse_version(v: str) -> Optional[dict]:
    """"ClamAV 1.4.3/27843/Mon Nov 30 08:23:01 2026" → engine, signature version and their date (UTC)."""
    m = re.match(r"^ClamAV ([^/]+)(?:/(\d+)/(.+))?$", (v or "").strip())
    if not m:
        return None
    date = 0
    if m.group(3):
        # Without the weekday, as in Clam.php: only the date counts.
        parts = re.sub(r"^[A-Za-z]{3}\s+", "", m.group(3).strip()).split()
        try:
            mon, day, hms, year = _MONTHS[parts[0][:3].title()], int(parts[1]), parts[2], int(parts[3])
            h, mi, s = (int(x) for x in hms.split(":"))
            date = calendar.timegm((year, mon, day, h, mi, s, 0, 0, 0))
        except (KeyError, IndexError, ValueError):
            date = 0
    return {"engine": m.group(1), "signatures": m.group(2) or "", "date": date}


def verdict(answer: str) -> ClamResult:
    """clamd's answer to INSTREAM: "stream: OK", "stream: <name> FOUND" or "<reason> ERROR"."""
    answer = (answer or "").strip()
    if answer == "stream: OK":
        return ClamResult(CLEAN)
    m = re.match(r"^stream: (.+) FOUND$", answer)
    if m:
        return ClamResult(INFECTED, m.group(1)[:120])
    if answer == "":
        return ClamResult(ERROR, "", "no answer in time")
    reason = re.sub(r"\s*ERROR$", "", answer)[:120]
    return ClamResult(SKIPPED if "size limit" in answer else ERROR, "", reason)


class Clam:
    def __init__(self, sock: str = "", timeout: float = 10.0, max_bytes: int = MAX_BYTES):
        """sock: "" = the first of SOCKETS that answers; else a unix socket path ("/run/…",
        "unix:///run/…") or "tcp://host:port" / "host:port"."""
        self.timeout = timeout
        self.max_bytes = max_bytes
        self.address = self._find() if not (sock or "").strip() else address_of(sock)

    @staticmethod
    def _find() -> str:
        """The first known socket that exists (unix) or accepts a connection (TCP, half a second)."""
        for s in SOCKETS:
            if s.startswith("/"):
                if os.path.exists(s):
                    return "unix://" + s
                continue
            try:
                host, port = s[6:].rsplit(":", 1)
                socket.create_connection((host, int(port)), 0.5).close()
                return s
            except OSError:
                continue
        return ""

    def _open(self) -> Optional[socket.socket]:
        if not self.address:
            return None
        try:
            if self.address.startswith("unix://"):
                c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                c.settimeout(min(2.0, self.timeout))
                c.connect(self.address[7:])
            else:
                host, port = self.address[6:].rsplit(":", 1)
                c = socket.create_connection((host.strip("[]"), int(port)), min(2.0, self.timeout))
        except (OSError, ValueError):
            return None
        c.settimeout(self.timeout)
        return c

    @staticmethod
    def _answer(c: socket.socket) -> str:
        out = b""
        try:
            while len(out) < 4096 and b"\0" not in out:
                b = c.recv(1024)
                if not b:
                    break
                out += b
        except socket.timeout:
            return ""
        except OSError:
            pass
        return out.split(b"\0", 1)[0].decode("utf-8", "replace").rstrip("\n")

    def command(self, cmd: str) -> str:
        """One short command ("PING", "VERSION"): its answer, or "" when clamd does not answer."""
        c = self._open()
        if c is None:
            return ""
        try:
            c.sendall(b"z" + cmd.encode("ascii") + b"\0")
            return self._answer(c)
        except OSError:
            return ""
        finally:
            c.close()

    def ping(self) -> bool:
        return self.command("PING") == "PONG"

    def version(self) -> Optional[dict]:
        """clamd 1.5 can switch VERSION off (EnableVersionCommand, off in Ubuntu's clamd.conf): it answers
        "COMMAND UNAVAILABLE", and VERSIONCOMMANDS, which is always there, gives the same before a "|"."""
        v = self.command("VERSION")
        if not v.startswith("ClamAV "):
            v = self.command("VERSIONCOMMANDS").split("|", 1)[0].strip()
        return parse_version(v)

    def _too_big(self) -> str:
        n = self.max_bytes
        return f"larger than {n // 1048576} MB" if n >= 1048576 else f"larger than {n} bytes"

    def scan_file(self, path: str) -> ClamResult:
        """One file, streamed to clamd. Symbolic links are not followed."""
        try:
            st = os.lstat(path)
        except OSError:
            return ClamResult(SKIPPED, "", "not a regular file")
        if not stat.S_ISREG(st.st_mode):
            return ClamResult(SKIPPED, "", "not a regular file")
        if st.st_size > self.max_bytes:
            return ClamResult(SKIPPED, "", self._too_big())
        try:
            with open(path, "rb") as f:
                return self.scan_stream(f)
        except OSError:
            return ClamResult(ERROR, "", "unreadable")

    def scan_bytes(self, data: bytes) -> ClamResult:
        return self.scan_stream(io.BytesIO(data))

    def scan_stream(self, f: BinaryIO, length: Optional[int] = None) -> ClamResult:
        """Whatever f gives (at most length bytes, when given), streamed to clamd."""
        if length is not None and length > self.max_bytes:
            return ClamResult(SKIPPED, "", self._too_big())
        c = self._open()
        if c is None:
            return ClamResult(ERROR, "", "no clamd" if not self.address else "clamd does not answer")
        try:
            try:
                c.sendall(b"zINSTREAM\0")
            except OSError:
                return ClamResult(ERROR, "", "clamd closed the connection")
            left = length
            sent = 0
            try:
                while left is None or left > 0:
                    chunk = f.read(CHUNK if left is None else min(CHUNK, left))
                    if not chunk:
                        break
                    sent += len(chunk)
                    if sent > self.max_bytes:
                        return ClamResult(SKIPPED, "", self._too_big())
                    if left is not None:
                        left -= len(chunk)
                    c.sendall(struct.pack(">I", len(chunk)) + chunk)
                c.sendall(struct.pack(">I", 0))
            except OSError:
                # clamd stops reading when the stream is over its limit; its answer says why.
                pass
            return verdict(self._answer(c))
        finally:
            c.close()


def scan_tree(clam: Clam, root: str, found=None) -> dict:
    """Every regular file under root through clamd, without following links. Moves nothing."""
    out = {"root": root, "scanned": 0, "infected": [], "skipped": 0, "errors": 0}
    for folder, dirs, files in os.walk(root, followlinks=False):
        dirs.sort()
        for name in sorted(files):
            path = os.path.join(folder, name)
            res = clam.scan_file(path)
            if res.status == ERROR and res.detail in ("no clamd", "clamd does not answer"):
                out["error"] = res.detail
                return out
            if res.status == INFECTED:
                out["scanned"] += 1
                out["infected"].append({"path": path, "signature": res.signature})
                if found is not None:
                    found(path, res.signature)
            elif res.status == CLEAN:
                out["scanned"] += 1
            elif res.status == SKIPPED:
                out["skipped"] += 1
            else:
                out["errors"] += 1
    return out


def status(clam: Clam, now: Optional[float] = None) -> list:
    """The lines of «python -m draco_insomnis.clam»."""
    if not clam.address:
        return ["clamd: not found (Draco looked in " + ", ".join(SOCKETS) + "). Draco never installs ClamAV."]
    if not clam.ping():
        return [f"clamd: {clam.address} does not answer"]
    lines = [f"clamd: {clam.address} answers"]
    v = clam.version()
    if v is None:
        lines.append("engine: clamd answers, but does not say its version")
        return lines
    lines.append(f"engine: ClamAV {v['engine']}" + (f", signatures {v['signatures']}" if v["signatures"] else ""))
    if v["date"]:
        age = int(((time.time() if now is None else now) - v["date"]) // 86400)
        when = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(v["date"]))
        lines.append(f"signatures from {when}" + (f" — {age} days old: is freshclam running?" if age >= OLD_AFTER // 86400 else ""))
    return lines


def main(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    sock = ""
    if "--socket" in args:
        i = args.index("--socket")
        sock = args[i + 1] if i + 1 < len(args) else ""
        del args[i:i + 2]
    as_json = "--json" in args
    args = [a for a in args if a != "--json"]
    clam = Clam(sock)
    if not args or args[0] == "status":
        print("\n".join(status(clam)))
        return 0 if clam.address and clam.ping() else 2
    if args[0] != "scan" or len(args) < 2:
        print("usage: python -m draco_insomnis.clam [status | scan <folder> [--json]] [--socket <address>]", file=sys.stderr)
        return 64
    root = args[1]
    if not os.path.isdir(root):
        print(f"not a folder: {root}", file=sys.stderr)
        return 64
    if not clam.address:
        print("clamd: not found. Draco never installs ClamAV.", file=sys.stderr)
        return 2
    res = scan_tree(clam, root, None if as_json else lambda p, s: print(f"FOUND {p}: {s}"))
    if as_json:
        print(json.dumps(res))
    else:
        if res.get("error"):
            print(f"clamd: {res['error']}", file=sys.stderr)
        print(f"scanned {res['scanned']} files, found {len(res['infected'])}, skipped {res['skipped']}"
              + (f", errors {res['errors']}" if res["errors"] else "") + ". Nothing was moved.")
    if res.get("error"):
        return 2
    return 1 if res["infected"] else 0


if __name__ == "__main__":
    sys.exit(main())
