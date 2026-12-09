# ADR 0013 — Draco Agent: antivirus and light EDR for Linux hosts

> Editorial note: this module was approved under the name «Guardia». Since ADR 0016 its current name is «Vigía».

- **Status:** implemented in 0.4.0, 2026-12-03 (D1–D8: #173–#182), and running on node-02 and the MiniPC. Accepted by the owner on 2026-12-02, with the three recommendations (Python, automatic quarantine off by default, node-02 before the MiniPC). The owner had chosen the whole plan (D1 to D8) brought from another assistant, after we compared it with what Draco already has.
- **Scope:** a new part of Draco that runs on Linux hosts where we have root: the MiniPC (node-01), node-02 and any VPS. Not the WordPress plugin: on shared hosting there is no clamd, no root and no long-running process.

## Context

What Draco already has (ADR 0002, 0004, 0008, 0012):
- a clamd client (unix socket or TCP, `INSTREAM`, `VERSION`/`VERSIONCOMMANDS`) in PHP and Python;
- uploads checked by ClamAV in WordPress, the server edition and the Python adapters;
- `draco scan <folder>`, which sends **every** file to clamd each time;
- in WordPress, Guardia: a baseline, incremental by fingerprints, quarantine with put-back, deletion after a downloaded copy and a code, an optional second administrator, and a sealed SHA-256 record;
- a ClamAV card in Integrity, and the security posture score.

What is missing for a host antivirus:
- an inventory, so a second scan only reads what changed;
- a queue with priorities, and a rescan after new signatures that does not reread everything;
- quarantine and restore for `draco scan`;
- watching in real time;
- any signal that is not a signature (behaviour);
- one place that shows all of it in the MiniPC console and, optionally, the Hub.

Since 2-dic, the nodes session also runs a nightly ClamAV pass on node-01 and node-02 (`opnv-clamav-scan.timer`, `clamdscan --fdpass`). Its state goes to `/var/lib/opnv-clamav/status.json`, which the console shows. The agent replaces that pass, and that session agreed to switch to it.

## Decision

### Shape

**Draco Agent** is a Python 3 service in the existing `draco_insomnis` package (Python is what the MiniPC console runs, and the clamd client is already there). It is one `draco-agent` process run by systemd, with these parts:
- **Scheduler**: scheduled and manual scans, retries, load limits.
- **Inventory**: path, size, mtime, inode, SHA-256, last scan and result.
- **Providers**: the only code that talks to an engine, behind one interface: `scan_file`, `scan_stream`, `version`, `health`. ClamAV first (clamd only, never `clamscan`), YARA second (local rules, optional). Commercial EDRs are out of scope: we have no access to test them.
- **Risk engine**: a score from 0 to 100 with its factors.
- **Quarantine**: isolate, restore, purge.
- **Events**: an audit record sealed with a SHA-256 chain, like Guardia's.
- **Local API**: REST on a unix socket (and optionally 127.0.0.1), OpenAPI 3.1 in the repo, token required.

### Contracts

- **API** (`/api/v1`):
  - `POST /scans` (file, directory, stream) answers 202 with a `scanId`;
  - `GET /scans/{id}`;
  - `POST /inventory/files`, `GET /inventory/files/{id}`, `GET /inventory/changed`;
  - `POST /quarantine`, `POST /quarantine/{id}/restore`, `POST /quarantine/{id}/purge`;
  - `GET /risk/{fileId}`, `GET /engine/status`, `GET /dashboard/summary`.
  - Every error uses one schema (`code`, `message`, `details`, `requestId`). clamd down is a 503 and the dashboard says «degraded».
- **SQLite** (WAL, `synchronous=NORMAL`, `foreign_keys=ON`):
  - **tables:** `draco_files` (path is unique), `draco_scan_history`, `draco_quarantine`, `draco_scan_queue` (index on status, priority and queued_at), `draco_engine_status` and `draco_events` (sealed);
  - **migrations:** numbered, forward only.

### D1 and D2: antivirus with an incremental inventory

- **Incremental:**
  - **First pass:** the whole tree.
  - **Afterwards:** a file whose size, mtime and inode did not change is not read at all. A changed one is hashed. If the hash did not change, only its details are updated. If it did, the file is queued.
- **Queue order:** CRITICAL, then HIGH, NORMAL and LOW.
  - CRITICAL: uploads of the sites, `/tmp`, new files in the web roots.
  - HIGH: executables, scripts, PHP, shared libraries.
  - NORMAL: documents.
  - LOW: media and backups.
- **After new signatures:** the risky files are rescanned first: executables and scripts, then the recent ones, then those never scanned, and the rest slowly.
- **Exclusions:** `node_modules`, `vendor`, caches and snapshots, unless they change.
- **Quarantine:**
  - the file goes to a root-only folder (0400), with its path, owner, mode, hash and signature;
  - restoring puts it back as it was;
  - purging needs an explicit confirmation and is recorded;
  - **automatic quarantine is off by default**: a detection is recorded and shown, as in Guardia.
- **freshclam** stays the system's own. The agent reads the version and the date of the signatures, and warns after 3 days.

### D3: real time

- **How:** fanotify (`FAN_CLOSE_WRITE`) on the configured paths: uploads, web roots, `/tmp`, Downloads. It needs `CAP_SYS_ADMIN`. Where there is no fanotify, inotify, which is slower and cannot see everything.
- **What it does:** each new or written file goes to the CRITICAL queue. Nothing is blocked before it is written; this is scan-on-write, not on-access blocking.

### D4: risk engine

- **Factors:** ClamAV or YARA result, executable bit, PHP in an uploads folder, high entropy, age (new), origin (download, upload, package manager) and how often the hash is seen.
- **Output:** a score with its factors, so every number can be explained. Package-manager files (dpkg checksums) lower the risk.

### D5: local telemetry

- **What is read:** process starts (from `/proc`, and from auditd `execve` when it is installed), listening and outgoing connections (`/proc/net`), new systemd units, cron entries and `authorized_keys`.
- **Where it stays:** on the host. Only counts and findings are kept, not command lines with secrets: arguments are cut, and anything that looks like a password or token is masked.

### D6: light EDR

Correlation rules written in code, not a rule language, each with its test:
- the web server's user starts a shell;
- `curl` or `wget` piped to `sh`;
- a file made executable in `/tmp` and then run;
- a new cron entry or systemd unit right after a web upload;
- a new SSH key.

The only response is an alert. Stopping a process or isolating the host waits for a person's approval in the console.

### D7: MiniPC

The console card «Seguridad» reads `GET /dashboard/summary`:
- engine and signatures;
- the queue;
- threats, quarantine and the last scan;
- real time on or off.

The nightly pass of the nodes session becomes a call to the agent, or is removed. `status.json` is written from the agent's summary until the console reads the API.

### D8: OPNV Hub (optional, off by default)

- **What is sent:** a summary to the Hub: counts, engine and signature versions, the names of the signatures found and the hashes of infected files.
- **What is never sent:** file contents, paths outside the web roots, command lines.

The Hub can then show every device and its alerts. Policies pushed from the Hub come later, behind their own ADR.

## Acceptance (gate for D1 and D2)

| Test | What it proves |
| --- | --- |
| DRA-FILE-001 | 100 files listed, each with a hash, 0 errors. |
| DRA-FILE-002 | 5 of 100 files changed: 5 queued, 95 skipped. |
| DRA-SCAN-001 | A clean file comes back `clean`. |
| DRA-SCAN-002 | EICAR comes back `infected` with its signature. |
| DRA-QUAR-001 | Quarantine moves the file and records an event, and the dashboard shows it. |
| DRA-QUAR-002 | Restore puts it back with its owner and mode, recorded. |
| DRA-QUEUE-001 | CRITICAL, then HIGH, then LOW. |
| DRA-API-001 | Every response validates against the OpenAPI file. |
| DRA-PERF-001 | On the MiniPC, 100,000 files: the second pass takes under 10 % of the first. |
| DRA-SEC-001 | clamd stopped: a structured 503, and the dashboard says «degraded». |
| DRA-AUDIT-001 | The sealed chain verifies, and a changed entry is detected. |

No test may be disabled. Every one runs in CI against a real clamd (the test image with test signatures we already use).

D3 to D8 each get their own gate in the PR that builds them.

## Consequences

- **What it is:** a root service, so more attack surface. The API is local only and needs a token; providers never run external programs (`clamscan`, shells); paths are resolved and checked before every move.
- **Load on the MiniPC:** the first pass is the expensive one. It runs at low CPU and I/O priority (`nice`, `ionice`), and the queue has a rate limit.
- **What it is not:** a desktop EDR. It does not read process memory and does not block before a write.
- **Releases:** the agent goes in the Python package (PyPI) as Draco 0.4.x, with a systemd unit and, later, a Debian package. The WordPress plugin is not touched.
- **Privacy:** everything stays on the host unless D8 is switched on. The privacy page gets a section when D5 or D8 ship.

## Settled with the owner (2026-12-02)

1. **Language:** Python, in the `draco_insomnis` package, with no dependencies, the same as the rest of the Python edition.
2. **Automatic quarantine:** off by default. A detection is recorded and shown; quarantine is a person's action.
3. **Order:** D1 and D2 on node-02 first, as staging, then the MiniPC.
