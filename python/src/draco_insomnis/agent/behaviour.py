"""Local telemetry (docs/adr/0013, D5): programs that start, persistence (cron, systemd, SSH keys, preload,
uid-0 accounts) and listening ports. Everything stays on the host; only alerts and counts are kept.

Programs: the kernel's process connector (netlink, needs root) reports every exec as it happens; without
it, /proc is polled every two seconds (programs that live less than that are missed). Standard library only.
"""
from __future__ import annotations

import errno
import glob
import hashlib
import os
import pwd
import socket
import struct
import threading
import time
from collections import deque
from typing import Callable, Dict, Iterable, List, Optional, Set, Tuple

# connector.h / cn_proc.h
NETLINK_CONNECTOR = 11
CN_IDX_PROC = 1
CN_VAL_PROC = 1
PROC_CN_MCAST_LISTEN = 1
PROC_EVENT_EXEC = 0x00000002
NLMSG_DONE = 3
_NLHDR = struct.Struct("=IHHII")
_CNMSG = struct.Struct("=IIIIHH")
_EVHDR = struct.Struct("=IIQ")  # what, cpu, timestamp_ns
#: Unreadable exec pids, with none read, after which the process connector is given up for /proc polling.
FALLBACK_AFTER = 50

PERSISTENCE = {
    "cron": ["/etc/crontab", "/etc/cron.d/*", "/etc/cron.hourly/*", "/etc/cron.daily/*", "/etc/cron.weekly/*", "/etc/cron.monthly/*",
             "/var/spool/cron/crontabs/*", "/var/spool/cron/*"],
    "systemd": ["/etc/systemd/system/*.service", "/etc/systemd/system/*.timer", "/etc/systemd/system/*.socket", "/etc/systemd/system/*.path",
                "/etc/systemd/system/*/*.service", "/etc/systemd/system/*/*.timer", "/root/.config/systemd/user/*", "/home/*/.config/systemd/user/*",
                "/etc/rc.local", "/etc/init.d/*"],
    "ssh_key": ["/root/.ssh/authorized_keys", "/root/.ssh/authorized_keys2", "/home/*/.ssh/authorized_keys", "/home/*/.ssh/authorized_keys2"],
    "preload": ["/etc/ld.so.preload"],
    "root_user": ["/etc/passwd"],
}


def read_proc(pid: int, root: str = "/proc") -> Optional[Dict]:
    """exe, cmdline, user, ppid and start time of one process; None if it is already gone."""
    base = "%s/%d" % (root, pid)
    try:
        with open(base + "/cmdline", "rb") as f:
            cmd = f.read(4096).replace(b"\0", b" ").decode("utf-8", "replace").strip()
        with open(base + "/status", encoding="utf-8", errors="replace") as f:
            status = f.read()
        with open(base + "/stat", encoding="utf-8", errors="replace") as f:
            stat_fields = f.read().rsplit(")", 1)[1].split()
    except OSError:
        return None
    try:
        exe = os.readlink(base + "/exe")
    except OSError:
        exe = cmd.split(" ", 1)[0] if cmd else ""
    ppid, uid = 0, -1
    for line in status.splitlines():
        if line.startswith("PPid:"):
            ppid = int(line.split()[1])
        elif line.startswith("Uid:"):
            uid = int(line.split()[1])
    try:
        user = pwd.getpwuid(uid).pw_name if uid >= 0 else ""
    except KeyError:
        user = str(uid)
    return {"pid": pid, "exe": exe.replace(" (deleted)", ""), "cmdline": cmd, "user": user, "uid": uid, "ppid": ppid,
            "start": int(stat_fields[19]) if len(stat_fields) > 19 else 0}


def parse_proc_event(buf: bytes) -> List[int]:
    """Pure: the pids of the exec events in one netlink read."""
    out = []
    off = 0
    while off + _NLHDR.size <= len(buf):
        nl_len = _NLHDR.unpack_from(buf, off)[0]
        if nl_len < _NLHDR.size or off + nl_len > len(buf):
            break
        p = off + _NLHDR.size + _CNMSG.size
        if p + _EVHDR.size + 8 <= off + nl_len:
            what = _EVHDR.unpack_from(buf, p)[0]
            if what == PROC_EVENT_EXEC:
                _pid, tgid = struct.unpack_from("=II", buf, p + _EVHDR.size)
                out.append(tgid)
        off += (nl_len + 3) & ~3
    return out


class ExecWatcher:
    """Calls on_exec(event) for each program started: the event has the program and its parent."""

    def __init__(self, on_exec: Callable[[Dict], None], backend: str = "auto", poll_seconds: float = 2.0):
        self.on_exec = on_exec
        self.wanted = backend
        self.backend = "off"
        self.error = ""
        self.poll_seconds = poll_seconds
        self.stats = {"execs": 0, "overflows": 0}
        self._stop = threading.Event()
        self._sock: Optional[socket.socket] = None
        self._seen: Set[int] = set()
        self._thread: Optional[threading.Thread] = None
        self._me = os.getpid()

    def start(self) -> str:
        if self.wanted in ("auto", "netlink") and self._open_netlink():
            self.backend = "netlink"
            target = self._netlink_loop
        elif self.wanted in ("auto", "poll"):
            self.backend = "poll"
            # Taken here, before the thread starts: a program started right after start() is then reported.
            self._seen = {int(p) for p in os.listdir("/proc") if p.isdigit()}
            target = self._poll_loop
        else:
            return "off"
        self._thread = threading.Thread(target=target, name="draco-exec", daemon=True)
        self._thread.start()
        return self.backend

    def stop(self) -> None:
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
        if self._thread is not None:
            self._thread.join(timeout=5)

    def _open_netlink(self) -> bool:
        try:
            s = socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, NETLINK_CONNECTOR)
            # A busy host starts hundreds of programs a second: a large buffer (forced, as root) keeps up.
            for opt in (33, socket.SO_RCVBUF):  # 33 = SO_RCVBUFFORCE
                try:
                    s.setsockopt(socket.SOL_SOCKET, opt, 8 * 1024 * 1024)
                    break
                except OSError:
                    continue
            s.bind((0, CN_IDX_PROC))
            port = s.getsockname()[0]
            msg = _CNMSG.pack(CN_IDX_PROC, CN_VAL_PROC, 0, 0, 4, 0) + struct.pack("=I", PROC_CN_MCAST_LISTEN)
            s.send(_NLHDR.pack(_NLHDR.size + len(msg), NLMSG_DONE, 0, 0, port) + msg)
            s.settimeout(1.0)
        except (OSError, AttributeError) as e:
            self.error = "netlink: %s" % e
            return False
        self._sock = s
        return True

    def _emit(self, pid: int) -> bool:
        """True when the process could be read."""
        if pid == self._me:
            return True
        p = read_proc(pid)
        if p is None:
            return False
        parent = read_proc(p["ppid"]) if p["ppid"] > 1 else None
        p.update({"parent_exe": parent["exe"] if parent else "", "parent_cmdline": parent["cmdline"] if parent else "",
                  "parent_user": parent["user"] if parent else "", "at": int(time.time())})
        self.stats["execs"] += 1
        self.on_exec(p)
        return True

    def _netlink_loop(self) -> None:
        # The kernel reports pids of the initial pid namespace. In another one (a container, a WSL distro)
        # they do not exist in our /proc: after FALLBACK_AFTER unreadable ones and none read, poll instead.
        hits = misses = 0
        while not self._stop.is_set():
            if hits == 0 and misses >= FALLBACK_AFTER:
                self.error = "netlink: the kernel's pids are not this /proc's (another pid namespace); polling /proc instead"
                try:
                    self._sock.close()
                except OSError:
                    pass
                self._sock = None
                self._seen = {int(p) for p in os.listdir("/proc") if p.isdigit()}
                self.backend = "poll"
                self._poll_loop()
                return
            try:
                buf = self._sock.recv(65536)
            except socket.timeout:
                continue
            except OSError as e:
                if e.errno == errno.ENOBUFS:  # the kernel dropped events faster than they were read: count, go on
                    self.stats["overflows"] += 1
                    continue
                if self._stop.is_set():
                    return
                self.error = "netlink: %s" % e
                time.sleep(1)
                continue
            for pid in parse_proc_event(buf):
                try:
                    if self._emit(pid):
                        hits += 1
                    else:
                        misses += 1
                except Exception as e:  # noqa: BLE001 - one process that cannot be read never stops the watcher
                    self.error = "exec: %s" % e

    def _poll_loop(self) -> None:
        seen = self._seen
        while not self._stop.wait(self.poll_seconds):
            now = {int(p) for p in os.listdir("/proc") if p.isdigit()}
            for pid in sorted(now - seen):
                try:
                    self._emit(pid)
                except Exception as e:  # noqa: BLE001 - one process that cannot be read never stops the watcher
                    self.error = "exec: %s" % e
            seen = now


def _sha(path: str) -> Optional[str]:
    try:
        with open(path, "rb") as f:
            return hashlib.sha256(f.read(1 << 20)).hexdigest()
    except OSError:
        return None


def persistence_snapshot(spec: Dict[str, List[str]] = PERSISTENCE) -> Dict[Tuple[str, str], str]:
    """(kind, item) -> digest. SSH keys and uid-0 accounts are listed one by one, so only additions count."""
    out: Dict[Tuple[str, str], str] = {}
    for kind, patterns in spec.items():
        for pat in patterns:
            for path in glob.glob(pat):
                if not os.path.isfile(path) or os.path.islink(path):
                    continue
                if kind == "ssh_key":
                    try:
                        with open(path, encoding="utf-8", errors="replace") as f:
                            for line in f:
                                line = line.strip()
                                if line and not line.startswith("#"):
                                    out[(kind, path + "#" + hashlib.sha256(line.encode()).hexdigest()[:16])] = "key"
                    except OSError:
                        continue
                elif kind == "root_user":
                    try:
                        with open(path, encoding="utf-8", errors="replace") as f:
                            for line in f:
                                parts = line.split(":")
                                if len(parts) > 3 and parts[2] == "0":
                                    out[(kind, path + "#" + parts[0])] = "uid0"
                    except OSError:
                        continue
                else:
                    digest = _sha(path)
                    if digest:
                        out[(kind, path)] = digest
    return out


def diff(before: Dict[Tuple[str, str], str], after: Dict[Tuple[str, str], str], at: int) -> List[Dict]:
    """Pure: what is new or changed (removals are not alerted)."""
    out = []
    for key, digest in sorted(after.items()):
        if key not in before:
            out.append({"kind": key[0], "path": key[1], "what": "new", "at": at})
        elif before[key] != digest:
            out.append({"kind": key[0], "path": key[1], "what": "changed", "at": at})
    return out


def parse_listeners(text: str) -> Dict[str, int]:
    """Pure: local port -> socket inode of the LISTEN rows of /proc/net/tcp or tcp6."""
    out = {}
    for line in text.splitlines()[1:]:
        f = line.split()
        if len(f) > 9 and f[3] == "0A":
            port = int(f[1].rsplit(":", 1)[1], 16)
            out[str(port)] = int(f[9])
    return out


def listeners(proc: str = "/proc") -> Dict[Tuple[str, int], str]:
    """(proto, port) -> the program listening (best effort)."""
    inodes: Dict[int, Tuple[str, int]] = {}
    for proto in ("tcp", "tcp6"):
        try:
            with open("%s/net/%s" % (proc, proto), encoding="ascii", errors="replace") as f:
                for port, inode in parse_listeners(f.read()).items():
                    inodes[inode] = ("tcp", int(port))
        except OSError:
            continue
    out: Dict[Tuple[str, int], str] = {k: "" for k in inodes.values()}
    for pid in [p for p in os.listdir(proc) if p.isdigit()]:
        try:
            for fd in os.listdir("%s/%s/fd" % (proc, pid)):
                try:
                    link = os.readlink("%s/%s/fd/%s" % (proc, pid, fd))
                except OSError:
                    continue
                if link.startswith("socket:["):
                    ino = int(link[8:-1])
                    if ino in inodes and not out[inodes[ino]]:
                        try:
                            out[inodes[ino]] = os.path.basename(os.readlink("%s/%s/exe" % (proc, pid)))
                        except OSError:
                            out[inodes[ino]] = "pid %s" % pid
        except OSError:
            continue
    return out


class Recent:
    """The execs of the last seconds, for rules that look at siblings."""

    def __init__(self, seconds: int = 10, size: int = 2000):
        self.seconds = seconds
        self.items: deque = deque(maxlen=size)

    def add(self, ev: Dict) -> None:
        self.items.append(ev)

    def list(self, now: int) -> List[Dict]:
        while self.items and now - self.items[0].get("at", 0) > self.seconds:
            self.items.popleft()
        return list(self.items)
