"""Real time (docs/adr/0013, D3): every file written under the watched folders goes to the CRITICAL queue.

fanotify first: one mark per mount, the event «closed after writing» (FAN_CLOSE_WRITE), with the file's
path read from the descriptor the kernel gives; it needs CAP_SYS_ADMIN (the agent runs as root). Without
fanotify, inotify: one watch per folder, so only the critical folders. Nothing is blocked before it is
written: this is scan-on-write, not on-access blocking. Standard library only (ctypes).
"""
from __future__ import annotations

import ctypes
import ctypes.util
import errno
import os
import select
import struct
import threading
import time
from typing import Callable, Iterable, List, Optional, Tuple

# fanotify (linux/fanotify.h)
FAN_CLOSE_WRITE = 0x00000008
FAN_Q_OVERFLOW = 0x00004000
FAN_CLOEXEC = 0x00000001
FAN_NONBLOCK = 0x00000002
FAN_CLASS_NOTIF = 0x00000000
FAN_MARK_ADD = 0x00000001
FAN_MARK_MOUNT = 0x00000010
#: Linux 4.20+: the whole filesystem, whatever the mount namespace. The service runs in its own namespace
#: (systemd ProtectSystem), where a mount mark would only see writes made through its own copy of the mount.
FAN_MARK_FILESYSTEM = 0x00000100
FAN_NOFD = -1
FANOTIFY_METADATA_VERSION = 3
_FAN_META = struct.Struct("=IBBHQii")  # event_len, vers, reserved, metadata_len, mask, fd, pid (24 bytes)
O_LARGEFILE = 0o100000 if os.uname().machine in ("x86_64", "i686", "i386") else 0
AT_FDCWD = -100

# inotify (linux/inotify.h)
IN_CLOSE_WRITE = 0x00000008
IN_MOVED_TO = 0x00000080
IN_CREATE = 0x00000100
IN_Q_OVERFLOW = 0x00004000
IN_ISDIR = 0x40000000
IN_NONBLOCK = 0o4000
IN_CLOEXEC = 0o2000000
_IN_EVENT = struct.Struct("=iIII")  # wd, mask, cookie, len (16 bytes), then the name

_libc = None


def libc():
    global _libc
    if _libc is None:
        _libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
    return _libc


def parse_fanotify(buf: bytes) -> List[Tuple[int, int, int]]:
    """Pure: the events in what read() gave, as (mask, fd, pid). Stops at anything malformed."""
    out = []
    off = 0
    while off + _FAN_META.size <= len(buf):
        event_len, vers, _r, meta_len, mask, fd, pid = _FAN_META.unpack_from(buf, off)
        if vers != FANOTIFY_METADATA_VERSION or event_len < _FAN_META.size or off + event_len > len(buf):
            break
        out.append((mask, fd, pid))
        off += event_len
    return out


def parse_inotify(buf: bytes) -> List[Tuple[int, int, str]]:
    """Pure: the events in what read() gave, as (wd, mask, name)."""
    out = []
    off = 0
    while off + _IN_EVENT.size <= len(buf):
        wd, mask, _cookie, n = _IN_EVENT.unpack_from(buf, off)
        name = buf[off + _IN_EVENT.size: off + _IN_EVENT.size + n].split(b"\0", 1)[0].decode("utf-8", "surrogateescape")
        out.append((wd, mask, name))
        off += _IN_EVENT.size + n
    return out


def mounts_of(paths: Iterable[str]) -> List[str]:
    """The mount point of each path, each once (a fanotify mount mark covers the whole mount)."""
    out = []
    for p in paths:
        p = os.path.realpath(p)
        while not os.path.ismount(p) and p != "/":
            p = os.path.dirname(p)
        if p not in out:
            out.append(p)
    return out


class Watcher:
    """Calls on_path(path) for each regular file closed after writing under one of paths, unless excluded(path)."""

    def __init__(self, paths: Iterable[str], on_path: Callable[[str], None], excluded: Callable[[str], bool] = lambda p: False,
                 backend: str = "auto", inotify_paths: Optional[Iterable[str]] = None):
        self.paths = [os.path.realpath(p) for p in paths if os.path.isdir(p)]
        self.inotify_paths = [os.path.realpath(p) for p in (inotify_paths if inotify_paths is not None else self.paths) if os.path.isdir(p)]
        self.on_path = on_path
        self.excluded = excluded
        self.wanted = backend
        self.backend = "off"
        self.error = ""
        self.stats = {"events": 0, "delivered": 0, "ignored": 0, "overflows": 0, "watches": 0}
        self._fd = -1
        self._wds = {}
        #: The kind of each fanotify mark: "filesystem" (preferred) or "mount".
        self.marks: List[str] = []
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._me = os.getpid()

    # ---- start and stop

    def start(self) -> str:
        if self.wanted in ("auto", "fanotify") and self._start_fanotify():
            self.backend = "fanotify"
        elif self.wanted in ("auto", "inotify") and self._start_inotify():
            self.backend = "inotify"
        else:
            return "off"
        self._thread = threading.Thread(target=self._loop, name="draco-realtime", daemon=True)
        self._thread.start()
        return self.backend

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
        if self._fd >= 0:
            os.close(self._fd)
            self._fd = -1
        self.backend = "off"

    def _start_fanotify(self) -> bool:
        try:
            c = libc()
            c.fanotify_init.argtypes = [ctypes.c_uint, ctypes.c_uint]
            c.fanotify_mark.argtypes = [ctypes.c_int, ctypes.c_uint, ctypes.c_uint64, ctypes.c_int, ctypes.c_char_p]
            fd = c.fanotify_init(FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_NONBLOCK, os.O_RDONLY | O_LARGEFILE | os.O_CLOEXEC)
        except (OSError, AttributeError) as e:
            self.error = "fanotify: %s" % e
            return False
        if fd < 0:
            self.error = "fanotify: %s" % os.strerror(ctypes.get_errno())
            return False
        marked = 0
        for m in mounts_of(self.paths):
            for kind, flag in (("filesystem", FAN_MARK_FILESYSTEM), ("mount", FAN_MARK_MOUNT)):
                if libc().fanotify_mark(fd, FAN_MARK_ADD | flag, FAN_CLOSE_WRITE, AT_FDCWD, m.encode()) == 0:
                    marked += 1
                    self.marks.append(kind)
                    break
                self.error = "fanotify %s mark %s: %s" % (kind, m, os.strerror(ctypes.get_errno()))
        if marked:
            self.error = ""
        if marked == 0:
            os.close(fd)
            return False
        self._fd = fd
        self.stats["watches"] = marked
        return True

    def _start_inotify(self) -> bool:
        try:
            c = libc()
            c.inotify_add_watch.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
            fd = c.inotify_init1(IN_NONBLOCK | IN_CLOEXEC)
        except (OSError, AttributeError) as e:
            self.error = "inotify: %s" % e
            return False
        if fd < 0:
            self.error = "inotify: %s" % os.strerror(ctypes.get_errno())
            return False
        self._fd = fd
        for p in self.inotify_paths:
            self._watch_tree(p)
        if not self._wds:
            os.close(fd)
            self._fd = -1
            return False
        return True

    def _watch_tree(self, top: str) -> None:
        for folder, dirs, _files in os.walk(top, followlinks=False):
            dirs[:] = [d for d in dirs if not self.excluded(os.path.join(folder, d))]
            self._watch(folder)

    def _watch(self, folder: str) -> None:
        wd = libc().inotify_add_watch(self._fd, folder.encode("utf-8", "surrogateescape"), IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE)
        if wd >= 0:
            self._wds[wd] = folder
            self.stats["watches"] = len(self._wds)
        elif ctypes.get_errno() == errno.ENOSPC:
            self.error = "inotify: out of watches (fs.inotify.max_user_watches)"

    # ---- events

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                ready, _, _ = select.select([self._fd], [], [], 1.0)
            except (OSError, ValueError):
                return
            if not ready:
                continue
            try:
                buf = os.read(self._fd, 65536)
            except BlockingIOError:
                continue
            except OSError:
                return
            if self.backend == "fanotify":
                self._fanotify_events(buf)
            else:
                self._inotify_events(buf)

    def _fanotify_events(self, buf: bytes) -> None:
        for mask, fd, pid in parse_fanotify(buf):
            if mask & FAN_Q_OVERFLOW or fd == FAN_NOFD:
                self.stats["overflows"] += 1
                continue
            try:
                path = os.readlink("/proc/self/fd/%d" % fd)
            except OSError:
                path = ""
            finally:
                os.close(fd)
            self.stats["events"] += 1
            if pid == self._me or not path:
                self.stats["ignored"] += 1
                continue
            self._deliver(path)

    def _inotify_events(self, buf: bytes) -> None:
        for wd, mask, name in parse_inotify(buf):
            if mask & IN_Q_OVERFLOW:
                self.stats["overflows"] += 1
                continue
            folder = self._wds.get(wd)
            if folder is None or not name:
                continue
            path = os.path.join(folder, name)
            self.stats["events"] += 1
            if mask & IN_ISDIR:
                if mask & (IN_CREATE | IN_MOVED_TO) and not self.excluded(path):
                    self._watch_tree(path)  # a new folder: watch it and what is already in it
                continue
            if mask & (IN_CLOSE_WRITE | IN_MOVED_TO):
                self._deliver(path)

    def _deliver(self, path: str) -> None:
        if not any(path == p or path.startswith(p.rstrip("/") + "/") for p in self.paths) or self.excluded(path):
            self.stats["ignored"] += 1
            return
        try:
            if not os.path.isfile(path) or os.path.islink(path):
                self.stats["ignored"] += 1
                return
        except OSError:
            return
        self.stats["delivered"] += 1
        self.on_path(path)

    def state(self) -> dict:
        return {"backend": self.backend, "watches": self.stats["watches"], "events": self.stats["events"], "delivered": self.stats["delivered"],
                "overflows": self.stats["overflows"], "error": self.error or None, "since": None}


def wait_for(cond: Callable[[], bool], seconds: float) -> bool:
    """Polls cond until it is true or seconds pass (tests)."""
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.05)
    return cond()
