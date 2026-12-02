"""The risk engine (docs/adr/0013, D4): a score from 0 to 100 and the factors behind it, so every number
can be explained. A signature is 100; without one, what a file is, where it is and how new it is add up,
and a file the package manager installed and still matches lowers it. A high score without a signature is
recorded as an event; nothing is moved.
"""
from __future__ import annotations

import glob
import hashlib
import math
import os
import time
from typing import Dict, Iterable, List, Optional, Tuple

from .inventory import EXECUTABLE, SCRIPT, under

HIGH_AT = 70
MEDIUM_AT = 30
#: Bytes read to measure entropy: enough to see packed or encoded code, cheap on any file.
SAMPLE = 65536
#: Shannon entropy (bits per byte) above which a script's text is packed, encoded or obfuscated.
ENTROPY_HIGH = 5.8
NEW_FOR = 86400
TEMP = ("/tmp", "/var/tmp", "/dev/shm")
#: Extensions that pretend to be something harmless before the real one: «invoice.pdf.exe».
DECOY = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".jpeg", ".png", ".gif", ".txt", ".zip", ".mp3", ".mp4"}
WEIGHTS = {
    "php_in_uploads": 45,
    "program_in_temp": 35,
    "double_extension": 25,
    "obfuscated_script": 25,
    "new_program": 15,
    "hidden_script": 10,
    "executable_bit": 10,
    "package_file": -40,
    "common_copy": -10,
}


def entropy(data: bytes) -> float:
    """Shannon entropy in bits per byte (0 to 8)."""
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts if c)


def sample_entropy(path: str) -> Optional[float]:
    try:
        with open(path, "rb") as f:
            return round(entropy(f.read(SAMPLE)), 3)
    except OSError:
        return None


class PackageIndex:
    """Files a Debian package installed, with their MD5 (/var/lib/dpkg/info/*.md5sums), read once."""

    def __init__(self, folder: str = "/var/lib/dpkg/info"):
        self.folder = folder
        self._sums: Optional[Dict[str, str]] = None

    def sums(self) -> Dict[str, str]:
        if self._sums is None:
            out: Dict[str, str] = {}
            for f in glob.glob(os.path.join(self.folder, "*.md5sums")):
                try:
                    with open(f, encoding="utf-8", errors="replace") as fh:
                        for line in fh:
                            parts = line.rstrip("\n").split("  ", 1)
                            if len(parts) == 2 and len(parts[0]) == 32:
                                out["/" + parts[1].lstrip("/")] = parts[0]
                except OSError:
                    continue
            self._sums = out
        return self._sums

    def matches(self, path: str) -> bool:
        """True when a package installed this path and the file still has the package's MD5."""
        want = self.sums().get(path)
        if want is None:
            return False
        h = hashlib.md5(usedforsecurity=False) if _md5_flag() else hashlib.md5()
        try:
            with open(path, "rb") as f:
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    h.update(chunk)
        except OSError:
            return False
        return h.hexdigest() == want


def _md5_flag() -> bool:
    try:
        hashlib.md5(usedforsecurity=False)
        return True
    except TypeError:  # Python < 3.9 builds without the argument
        return False


def kind_of(path: str, mode: int) -> str:
    ext = os.path.splitext(path)[1].lower()
    if ext in SCRIPT:
        return "script"
    if ext in EXECUTABLE or (mode & 0o111):
        return "program"
    return "data"


def assess(f: dict, now: Optional[int] = None, critical: Iterable[str] = (), packaged: bool = False, copies: int = 1) -> Tuple[int, List[str]]:
    """Pure: the score and its factors for one file.

    f: path, mode, first_seen, scan_result, signature, entropy (or None).
    """
    now = int(time.time()) if now is None else now
    path = f["path"]
    name = os.path.basename(path)
    ext = os.path.splitext(name)[1].lower()
    kind = kind_of(path, int(f.get("mode") or 0))
    factors: List[str] = []
    if f.get("scan_result") == "infected":
        return 100, ["signature:" + (f.get("signature") or "unknown")]
    score = 0

    def add(factor: str, label: str = "") -> None:
        nonlocal score
        score += WEIGHTS[factor]
        factors.append(factor + (":" + label if label else ""))

    folder = os.path.dirname(path)
    in_uploads = "/uploads/" in path + "/" or under(path, critical)
    if ext in (".php", ".phtml", ".phar", ".pht", ".php5", ".php7") and "/uploads" in folder:
        add("php_in_uploads")
    if kind in ("script", "program") and under(path, TEMP):
        add("program_in_temp")
    stem_ext = os.path.splitext(os.path.splitext(name)[0])[1].lower()
    if stem_ext in DECOY and kind in ("script", "program"):
        add("double_extension", stem_ext + ext)
    ent = f.get("entropy")
    if kind == "script" and ent is not None and ent >= ENTROPY_HIGH:
        add("obfuscated_script", "%.1f" % ent)
    if kind in ("script", "program") and now - int(f.get("first_seen") or 0) < NEW_FOR:
        add("new_program")
    if kind == "script" and name.startswith("."):
        add("hidden_script")
    # A data file (by its extension: a document, an image, a CSV…) that can be run is out of place.
    if (int(f.get("mode") or 0) & 0o111) and ext and kind_of(path, 0) == "data":
        add("executable_bit")
    if packaged:
        add("package_file")
    if copies >= 5:
        add("common_copy", str(copies))
    if in_uploads and not factors:
        factors.append("origin:upload")
    return max(0, min(100, score)), factors


def level(score: int) -> str:
    return "high" if score >= HIGH_AT else ("medium" if score >= MEDIUM_AT else "low")
