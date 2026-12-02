"""A tiny stand-in for clamd, for tests (docs/adr/0008), like tests/fixtures/fake-clamd.php: speaks PING,
VERSION, VERSIONCOMMANDS and INSTREAM on a TCP port (or a unix socket) and calls a stream infected
when it holds DRACO_TEST_WEB_SHELL_MARKER or the EICAR test string.

    with FakeClamd() as clamd:          # clamd.address == "tcp://127.0.0.1:41234"
        ...
"""
import os
import socket
import struct
import threading

MARKER = b"DRACO_TEST_WEB_SHELL_MARKER"
EICAR_PART = b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE"


def eicar() -> bytes:
    """The EICAR test file, made here so the source holds no copy of it."""
    import base64
    return base64.b64decode("WDVPIVAlQEFQWzRcUFpYNTQoUF4pN0NDKTd9JEVJQ0FSLVNUQU5EQVJELUFOVElWSVJVUy1URVNULUZJTEUhJEgrSCo=")


class FakeClamd:
    def __init__(self, no_version=False, silent=False, limit=25 * 1024 * 1024, unix_path=None):
        self.no_version = no_version
        #: Accepts connections and never answers (a clamd that hangs).
        self.silent = silent
        self.limit = limit
        self.streams = []  # what each INSTREAM carried
        #: What VERSION / VERSIONCOMMANDS say; a test changes it to simulate new signatures (docs/adr/0013).
        self.version_line = "ClamAV 1.4.3/27843/Mon Nov 30 08:23:01 2026"
        if unix_path:
            if os.path.exists(unix_path):
                os.unlink(unix_path)
            self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.server.bind(unix_path)
            self.address = "unix://" + unix_path
        else:
            self.server = socket.socket()
            self.server.bind(("127.0.0.1", 0))
            self.address = "tcp://127.0.0.1:%d" % self.server.getsockname()[1]
        self.server.listen(16)
        self._stop = False
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def close(self):
        self._stop = True
        try:
            # Closing alone does not wake a thread blocked in accept(): the socket would take one more connection.
            self.server.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.server.close()
        except OSError:
            pass

    def _serve(self):
        while not self._stop:
            try:
                c, _ = self.server.accept()
            except OSError:
                return
            threading.Thread(target=self._one, args=(c,), daemon=True).start()

    @staticmethod
    def _exact(c, n):
        out = b""
        while len(out) < n:
            b = c.recv(n - len(out))
            if not b:
                return None
            out += b
        return out

    def _one(self, c):
        try:
            c.settimeout(10)
            cmd = b""
            while not cmd.endswith(b"\0"):
                b = c.recv(1)
                if not b:
                    return
                cmd += b
            if self.silent:
                c.recv(1 << 20)
                return
            cmd = cmd.rstrip(b"\0")
            if cmd == b"zPING":
                c.sendall(b"PONG\0")
            elif cmd == b"zVERSION":
                c.sendall(b"COMMAND UNAVAILABLE\0" if self.no_version else self.version_line.encode() + b"\0")
            elif cmd == b"zVERSIONCOMMANDS":
                c.sendall(self.version_line.replace("1.4.3", "1.5.4").encode() + b"| COMMANDS: SCAN QUIT RELOAD PING INSTREAM VERSIONCOMMANDS\0")
            elif cmd == b"zINSTREAM":
                data = b""
                while True:
                    head = self._exact(c, 4)
                    if head is None:
                        return
                    n = struct.unpack(">I", head)[0]
                    if n == 0:
                        break
                    if len(data) + n > self.limit:
                        c.sendall(b"INSTREAM size limit exceeded. ERROR\0")
                        return
                    chunk = self._exact(c, n)
                    if chunk is None:
                        return
                    data += chunk
                self.streams.append(data)
                if MARKER in data:
                    c.sendall(b"stream: Draco.Test.WebShell.UNOFFICIAL FOUND\0")
                elif EICAR_PART in data:
                    c.sendall(b"stream: Win.Test.EICAR_HDB-1 FOUND\0")
                else:
                    c.sendall(b"stream: OK\0")
            else:
                c.sendall(b"UNKNOWN COMMAND\0")
        except OSError:
            pass
        finally:
            c.close()
