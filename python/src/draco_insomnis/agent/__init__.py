"""Draco Agent: antivirus and light EDR for Linux hosts (docs/adr/0013).

D1 and D2: an incremental inventory in SQLite, a priority queue, engines behind one interface (ClamAV
through clamd first), quarantine with restore, a sealed record and a local API described by
openapi.json. No dependencies outside the standard library. Run it with «python -m draco_insomnis.agent».
"""

CRITICAL = 0
HIGH = 1
NORMAL = 2
LOW = 3
PRIORITY_NAMES = {CRITICAL: "critical", HIGH: "high", NORMAL: "normal", LOW: "low"}
