"""Uploaded files through ClamAV before the application sees them (docs/adr/0008): the same rules as
src/Core/UploadScan.php.

The adapters keep a multipart/form-data body in a temporary file (in memory up to 1 MB, then on disk),
hand the file parts to clamd straight from it, and give the application the same bytes afterwards. No
dependency: the multipart reader below only finds where each file starts and ends.

It fails open: no clamd, a clamd that does not answer, a file over clamd's limit, a body over
max_body or a request that runs out of time all let the upload through.
"""
from __future__ import annotations

import re
import tempfile
import time
from dataclasses import dataclass
from typing import BinaryIO, Callable, List, Optional

from .clam import ERROR, INFECTED, Clam

ENDPOINT = "clam:upload"
#: At most this long on one request's files; whatever is left after it goes through unscanned.
BUDGET = 20
#: At most this many files per request.
MAX_FILES = 20
#: Bodies over this size are not kept to be scanned (they go through as they are).
MAX_BODY = 128 * 1024 * 1024
#: The temporary file stays in memory up to this size.
IN_MEMORY = 1024 * 1024
_BLOCK = 65536
_HEAD_MAX = 16384


@dataclass
class FilePart:
    #: The form field ("docs[]", "avatar").
    field: str
    #: The file name the browser sent, without folders.
    name: str
    #: Where its bytes are in the body, and how many.
    start: int
    size: int


def spool() -> BinaryIO:
    return tempfile.SpooledTemporaryFile(max_size=IN_MEMORY)


def boundary_of(content_type: str) -> Optional[bytes]:
    """The boundary of a multipart/form-data body, or None when it is not one."""
    if not (content_type or "").lower().lstrip().startswith("multipart/form-data"):
        return None
    m = re.search(r'boundary=(?:"([^"]{1,70})"|([^\s;,"]{1,70}))', content_type, re.I)
    if not m:
        return None
    return (m.group(1) or m.group(2)).encode("latin-1", "replace")


def _find_all(f: BinaryIO, needle: bytes) -> List[int]:
    """Every position of needle in f, read in blocks (a match across two blocks is found too)."""
    out: List[int] = []
    f.seek(0)
    pos, tail, keep = 0, b"", len(needle) - 1
    while True:
        block = f.read(_BLOCK)
        if not block:
            return out
        data = tail + block
        base = pos - len(tail)
        i = data.find(needle)
        while i != -1:
            out.append(base + i)
            i = data.find(needle, i + 1)
        tail = data[-keep:] if keep else b""
        pos += len(block)


def _param(header: str, name: str) -> Optional[str]:
    m = re.search(r'(?:^|;)\s*' + name + r'\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^;]*))', header, re.I)
    if not m:
        return None
    value = m.group(1) if m.group(1) is not None else (m.group(2) or "").strip()
    return value.replace('\\"', '"')


def file_parts(f: BinaryIO, boundary: bytes, limit: int = 1000) -> List[FilePart]:
    """The file parts of a multipart/form-data body (parts with a file name), without empty ones (a
    file input left empty sends a part with filename="" and nothing in it)."""
    delim = b"--" + boundary
    f.seek(0)
    starts = [-2] if f.read(len(delim)) == delim else []
    starts += _find_all(f, b"\r\n" + delim)
    out: List[FilePart] = []
    for a, b in zip(starts, starts[1:]):
        if len(out) >= limit:
            break
        f.seek(a + 2 + len(delim))
        head = f.read(min(_HEAD_MAX, max(0, b - (a + 2 + len(delim)))))
        if head.startswith(b"--"):
            break
        end = head.find(b"\r\n\r\n")
        if end == -1:
            continue
        headers = head[:end].decode("utf-8", "replace")
        disposition = next((line.split(":", 1)[1] for line in headers.split("\r\n")
                            if line.lower().startswith("content-disposition:")), "")
        name = _param(disposition, "filename")
        if name is None:
            star = _param(disposition, r"filename\*")
            name = re.sub(r"^[^']*'[^']*'", "", star) if star is not None else None
        if name is None:
            continue
        start = a + 2 + len(delim) + end + 4
        size = b - start
        if name == "" and size <= 0:
            continue
        name = re.split(r"[\\/]", name)[-1][:190]
        out.append(FilePart(_param(disposition, "name") or "", name, start, max(0, size)))
    return out


class _Window:
    """A part of the body, read like a file, without copying it."""

    def __init__(self, f: BinaryIO, start: int, size: int):
        self.f, self.pos, self.left = f, start, size

    def read(self, n: int = -1) -> bytes:
        if self.left <= 0:
            return b""
        n = self.left if n < 0 else min(n, self.left)
        self.f.seek(self.pos)
        data = self.f.read(n)
        self.pos += len(data)
        self.left -= len(data)
        return data


@dataclass
class Found:
    name: str
    signature: str


@dataclass
class Outcome:
    #: What clamd found, file by file.
    found: List[Found]
    #: The first file clamd could not check, and why (a clamd that does not answer…).
    error: Optional[Found] = None
    #: No clamd here at all (nothing to write down).
    no_clamd: bool = False


def scan(clam: Clam, f: BinaryIO, parts: List[FilePart], clock: Callable[[], float] = time.monotonic) -> Outcome:
    """Scans at most MAX_FILES file parts in at most BUDGET seconds."""
    out = Outcome([])
    until = clock() + BUDGET
    for p in parts[:MAX_FILES]:
        if clock() > until:
            break
        res = clam.scan_stream(_Window(f, p.start, p.size), p.size)
        if res.status == ERROR and res.detail == "no clamd":
            return Outcome([], None, True)
        if res.status == ERROR:
            out.error = out.error or Found(p.name, res.detail)
        elif res.status == INFECTED:
            out.found.append(Found(p.name, res.signature))
    return out
