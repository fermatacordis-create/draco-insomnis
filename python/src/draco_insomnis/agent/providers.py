"""Engines behind one interface (docs/adr/0013): the rest of the agent never talks to an engine directly.

ClamAV first, through clamd only (never clamscan): signatures stay loaded in clamd's memory and files are
streamed over its socket. Another engine (YARA, later) implements the same four methods.
"""
from __future__ import annotations

from typing import BinaryIO, Optional

from ..clam import CLEAN, ERROR, INFECTED, SKIPPED, Clam, ClamResult

__all__ = ["Provider", "ClamAvProvider", "CLEAN", "ERROR", "INFECTED", "SKIPPED", "ClamResult", "UNAVAILABLE"]

#: An engine that cannot be reached: the item stays queued, nothing is recorded against the file.
UNAVAILABLE = ("no clamd", "clamd does not answer", "clamd closed the connection", "no answer in time")


class Provider:
    """What every engine offers. Results are ClamResult: clean, infected (with a signature), skipped, error."""

    name = "none"

    def scan_file(self, path: str) -> ClamResult:  # pragma: no cover - interface
        raise NotImplementedError

    def scan_stream(self, f: BinaryIO, length: Optional[int] = None) -> ClamResult:  # pragma: no cover
        raise NotImplementedError

    def version(self) -> Optional[dict]:  # pragma: no cover
        """{"engine": "1.4.3", "signatures": "27843", "date": unix time} or None."""
        raise NotImplementedError

    def health(self) -> str:  # pragma: no cover
        """"healthy" or "unavailable"."""
        raise NotImplementedError

    @staticmethod
    def unavailable(res: ClamResult) -> bool:
        return res.status == ERROR and res.detail in UNAVAILABLE


class ClamAvProvider(Provider):
    name = "clamav"

    def __init__(self, sock: str = "", timeout: float = 30.0, max_mb: int = 25):
        self.clam = Clam(sock, timeout, max_mb * 1024 * 1024)

    @property
    def address(self) -> str:
        return self.clam.address

    def scan_file(self, path: str) -> ClamResult:
        return self.clam.scan_file(path)

    def scan_stream(self, f: BinaryIO, length: Optional[int] = None) -> ClamResult:
        return self.clam.scan_stream(f, length)

    def version(self) -> Optional[dict]:
        return self.clam.version()

    def health(self) -> str:
        return "healthy" if self.clam.address and self.clam.ping() else "unavailable"
