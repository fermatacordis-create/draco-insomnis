# Draco Insomnis for Python

The Draco Insomnis firewall for Python web apps, with **no dependencies**. It uses the same signatures
and limits as the WordPress, PrestaShop, Drupal, Joomla, Moodle, Laravel, Magento, server and
JavaScript editions, and runs the same shared test cases (`tests/vectors`), so every edition gives
the same answer to the same request.

| Where | How |
| --- | --- |
| FastAPI, Starlette, Django (ASGI), Quart, Litestar | `app.add_middleware(DracoASGI, …)` or `DracoASGI(app, …)` |
| Flask | `app.wsgi_app = DracoWSGI(app.wsgi_app, …)` |
| Django (WSGI) | `application = DracoWSGI(get_wsgi_application(), …)` |
| Anything else | `Gatekeeper(…).decide(DracoRequest(…))` |

Python 3.9 or newer.

## What it does

Draco checks requests in this order:

1. **Blocked addresses** can still read the site. They cannot post anything or open sensitive pages
   (login, sign-up and admin).
2. **Countries**, by default only for sensitive requests. Behind Cloudflare the country comes from
   Cloudflare; without it, from the monthly country list (see below).
3. **Firewall signatures**: SQL injection, path traversal, code injection, XSS in the URL, known
   scanners and probes for files like `.env` or `.git`, in the path, the query and the posted form or
   JSON (also when URL-encoded twice).
   - In `log` mode it only keeps evidence; in `block` mode it answers 403 with a page that never says
     which rule matched.
   - Five attacks in 10 minutes block the address for 7 days.
4. **Anti-copy pace**: pages a minute per address (default 120) and per /24 or /64 network (600),
   429 over the limit. Only HTML pages count. Google, Bing, Apple and Yandex may go faster once the
   reverse DNS proves who they are.
5. **Uploads through ClamAV**, off by default: on a server that runs `clamd`, the files of a request
   that passed are checked before your app sees them (see below).

The visitor's address is the connection's own unless you choose `proxy="xff"` or `proxy="cf"`, and
even then the header is only believed from a trusted proxy (local and private networks by default,
`trusted_proxies` when you list them, Cloudflare's ranges for `cf`). If Draco itself fails, the
request goes through.

## FastAPI

```python
from fastapi import FastAPI
from draco_insomnis.asgi import DracoASGI

app = FastAPI()
app.add_middleware(DracoASGI, waf="block", pace="block", headers=True)
```

The engine runs in a worker thread, so the event loop never waits on it (it may ask the DNS to prove a
search engine). Forms and JSON bodies up to 64 KB are read once and handed to your app unchanged.

## Flask and Django

```python
from draco_insomnis.wsgi import DracoWSGI

app.wsgi_app = DracoWSGI(app.wsgi_app, waf="block")             # Flask
application = DracoWSGI(get_wsgi_application(), waf="block")    # Django, wsgi.py
```

## Options

| Option | Default | |
| --- | --- | --- |
| `waf` | `"log"` | `"off"`, `"log"` or `"block"` |
| `pace` | `"off"` | `"off"`, `"log"` or `"block"`; `rate_ip`, `rate_net` (at least 10) |
| `proxy`, `trusted_proxies` | connection | `"cf"` or `"xff"`, and who may set them |
| `admin_ips` | none | addresses never inspected nor limited |
| `except_paths` | none | path prefixes never inspected (health checks, signed webhooks) |
| `sensitive` | login, sign-up, admin, `/token` | path endings that count as sensitive, besides any POST |
| `headers`, `hsts` | off | nosniff, SAMEORIGIN, referrer and permissions policy; HSTS over HTTPS |
| `geo` | off | `{"mode": "block" or "allow", "countries": [...], "action": "log" or "block", "scope": "sensitive" or "site", "lookup": GeoFile(...)}` |
| `review` | off | `{"secret": "16+ characters", "on_request": callable}` |
| `crowdsec` | off | `{"url": "http://127.0.0.1:8080", "api_key": "..."}` |
| `clam` | off | `{"mode": "log" or "block", "socket": "" (found by itself) or "tcp://clamd:3310", "timeout": 10, "max_body": 134217728}` (see below) |
| `store` | memory | anything with `bump`, `get`, `set`, `delete` (see below) |
| `on_event` | none | every line of evidence, as it is written |
| `texts` | English | the texts of the pages |

## Countries without Cloudflare

```python
from draco_insomnis import GeoFile

geo = GeoFile("/var/lib/myapp/draco-geo.bin")
app.add_middleware(DracoASGI, waf="block", geo={"mode": "block", "countries": ["XX"], "lookup": geo})
```

The same list as the other editions: DB-IP "IP to Country Lite" (CC BY 4.0), built monthly by this
project. It is downloaded on start when missing or older than 35 days, then checked once a day, and
only replaces the old file when the published SHA-256 matches. The lookup is local.

## "This is a mistake": review requests

```python
def mail_me(r):
    send_mail("Review", f"{r.email} ({r.ip}, rule {r.rule}): {r.message}")

app.add_middleware(DracoASGI, waf="block", review={"secret": os.environ["DRACO_SECRET"], "on_request": mail_me})
```

The 403 page carries a short form, signed for the address and the moment it was shown, with the rule
sealed, a trap field and 3 requests a day per address (50 per site). The visitor always gets the same
"Request sent" page. Draco never writes to the person who asks. Let someone through with
`gate.blocks.remove(ip)` or by adding the address to `admin_ips`.

## CrowdSec

```python
app.add_middleware(DracoASGI, waf="block", crowdsec={"url": "http://127.0.0.1:8080", "api_key": os.environ["CROWDSEC_KEY"]})
```

Bans from your own CrowdSec (key from `cscli bouncers add draco`) join the block list, synced in a
background thread at most once a minute. Ranges wider than /16 or /32 and `admin_ips` are never
imported; blocks you set yourself are never lifted by it. The other way, `crowdsec_line(event)` writes
evidence lines for the parser and scenario in `server/crowdsec`.

## Uploads through ClamAV

On a server that runs ClamAV's daemon (`clamd`), Draco can check every uploaded file before your app
sees it. It is the same check as in the server, WordPress and Laravel editions
([ADR 0008](../docs/adr/0008-clamav-uploads-and-scan.md)). Draco never installs ClamAV, and nothing
leaves the server: each file is streamed to `clamd`.

```python
app.add_middleware(DracoASGI, waf="block", clam={"mode": "block"})                      # FastAPI
app.wsgi_app = DracoWSGI(app.wsgi_app, waf="block", clam={"mode": "block"})              # Flask
application = DracoWSGI(get_wsgi_application(), clam={"mode": "log", "socket": "tcp://clamd:3310"})
```

- **What is checked.** The files of a `multipart/form-data` request (POST, PUT or PATCH), after the
  firewall has let it through: at most 20 files and 20 seconds a request, each file up to 25 MB
  (`clamd`'s own limit). ClamAV also looks inside ZIP files.
  - Draco keeps the body in a temporary file, in memory up to 1 MB and then on disk. It hands the
    files to `clamd` from there and gives your app exactly the same bytes afterwards.
  - Bodies over `max_body` (128 MB by default) are not kept, and go through unchecked.
- **Who is checked.** Everyone, `admin_ips` included, because a stolen account uploads too. Paths in
  `except_paths` are not checked.
- **Modes.** `log` writes down what ClamAV finds (`clam:upload`, verdict `doubtful`) and lets it
  through. `block` refuses the request with a 403 page that says the antivirus refused a file (with
  the review form, when reviews are on) and writes down `bot`.
- **It fails open.**
  - With no `clamd`, uploads pass and nothing is written down.
  - With a `clamd` that does not answer, uploads pass and Draco writes down `clam:error` once an hour.
- **Where it looks for `clamd`.** `/var/run/clamav/clamd.ctl` (Debian, Ubuntu), the RHEL sockets,
  then `127.0.0.1:3310`. Give `socket` for anything else. Your app's user needs permission to open
  the socket: if `python -m draco_insomnis.clam`, run as that user, says `clamd` does not answer,
  look at `LocalSocketMode` and `LocalSocketGroup` in `clamd.conf`.

The same client from the command line:

```sh
python -m draco_insomnis.clam                          # where clamd is, its engine, how old its signatures are
python -m draco_insomnis.clam scan /srv/app            # every regular file through clamd; moves nothing
python -m draco_insomnis.clam scan /srv/app --json --socket tcp://127.0.0.1:3310
```

`scan` does not follow symbolic links and skips files over 25 MB. It exits with 1 when something is
found and 2 when there is no `clamd`. ClamAV's PHP signatures have false positives, so a person
decides what to do with what it finds.

## Draco Agent: antivirus for a Linux host

For a server or a home machine where you have root and `clamd` runs ([ADR 0013](../docs/adr/0013-host-antivirus-agent.md)).
It is not part of the web middleware: it is a service of its own.

- **Incremental.** The first pass lists every file under the configured roots with its SHA-256 and sends
  it to `clamd`. Later passes do not read a file whose size, date and inode did not change; a changed one is
  hashed, and only a new hash is scanned again.
- **Most urgent first.** Files in the folders you mark as critical (uploads, `/tmp`, Downloads) go first, then
  programs and scripts, then documents, and media and backups last.
- **New signatures.** When `freshclam` updates them, programs and scripts are scanned again first, then
  recent files, then the rest.
- **Quarantine.** Off by default: a detection is recorded and shown, and a person moves the file. Quarantine is
  a root-only folder; restoring puts the file back with its owner and mode. Deleting for good needs the item's
  id typed again. Every step goes into a record sealed with SHA-256.
- **Real time.** A file closed after writing under the roots goes to the front of the queue and is scanned at
  once, by a worker of its own, even during a long pass. It uses fanotify, which watches whole mounts (as root);
  without it, inotify, on the critical folders only. Nothing is blocked before it is written: it is
  scan-on-write. Settings: `"realtime"` (on), `"realtime_paths"` (`[]` = the roots), `"realtime_backend"`
  (`auto`, `fanotify`, `inotify`, `off`) and `"realtime_max_per_minute"` (1200; past it, files wait for the
  next pass). The agent's own writes (restoring from quarantine) are ignored.
- **Risk score.** Every scanned file gets a score from 0 to 100 with the factors behind it. A signature is 100.
  Without one, these add up:
  - PHP in an uploads folder: 45;
  - a program or script in `/tmp`, `/var/tmp` or `/dev/shm`: 35;
  - a double extension (`invoice.pdf.exe`): 25;
  - an obfuscated script (high entropy in its first 64 KB): 25;
  - a new program: 15;
  - a hidden script: 10;
  - the executable bit on a data file: 10.

  These subtract:
  - a file a Debian package installed that still has the package's MD5: −40;
  - a hash found in five places or more: −10.

  A file that reaches 70 without a signature is recorded as an event (`risk_high`) and counted as `highRisk`
  in the summary. Nothing is moved. `GET /api/v1/risk` lists the highest scores.
- **Behaviour.** What starts and what stays, checked by rules written in code. The only response is an
  alert.
  - **What it watches:**
    - programs that start, from the kernel's process connector (as root), or else by polling `/proc` every
      2 s;
    - persistence: cron, systemd units and timers, SSH authorized keys, `/etc/ld.so.preload`, uid-0 accounts;
    - listening ports.
  - **Rules:**
    - the web server (or its user) starts a shell or an interpreter;
    - `curl`/`wget` piped into a shell;
    - a program run from `/tmp`, `/var/tmp` or `/dev/shm`;
    - a new cron entry or unit, raised when it comes right after a web upload;
    - a new SSH key, a changed preload, a new uid-0 account;
    - a new listening port.
  - **What is left out:** what web apps start on their own (mail, image tools, Laravel's `artisan`,
    Composer), plus `"behaviour_allow"` regular expressions.
  - **How alerts are kept:** an alert seen again is a counter, not a new alert. Command lines are cut to 300
    characters and their passwords, tokens and keys are masked. `GET /api/v1/alerts` lists them, and
    `POST /alerts/{id}/ack` marks one as seen.
  - **Stopping a process** is `POST /alerts/{id}/stop`. It needs `approvedBy` and the alert's id again, and
    acts only if the pid is still the same program.
- **Summary for a dashboard.** Every minute the service writes `/run/draco-public/summary.json`
  (`"summary_file"`), readable by everyone (0644). It holds:
  - the summary's counts and states;
  - for each open alert, only its rule, level, title, count and dates.

  There are never paths, file names or command lines in it. A dashboard (such as the MiniPC console) mounts
  the **folder** read-only. It is the folder, not the file, because each write is a rename and a file mount
  would keep the old one. The folder must not be `/run/draco`: a read-only mount still lets a process
  connect to the `agent.sock` there, and the agent refuses to write beside it. The folder is created once and
  never removed, so the mount stays valid when the agent restarts.
- **Summary for the OPNV Hub (optional, off by default).** With `"hub_report": true`, `"hub_url"` (https) and
  `"hub_site_id"`, the service posts to the Hub's fleet heartbeat (`/api/v1/fleet/heartbeat`) every 15 minutes
  (`"hub_interval_minutes"`).
  - **What is sent:** the dashboard summary above, plus, for each infected file, the signature's name and the
    file's SHA-256 (50 at most).
  - **What is never sent:** paths, file names, command lines or any file's contents.
  - **The key** is in `"hub_key_file"` (`/etc/draco/hub.key`). The agent sends nothing if group or others can
    read that file.
  - **The connection:** HTTPS with the system's certificates. A redirect is refused, so the key goes nowhere
    else.
  - **What the Hub answers:** its commands are ignored and only counted; policies from the Hub need their own
    ADR.
  - **State:** `hubReport` (`off`, `pending`, `ok` or `failing`) and `hubLastReportAt` in the summary. Only
    changes of state go in the sealed record.
- **Local API.** REST on a unix socket (`/run/draco/agent.sock`), with a token from `/etc/draco/agent.token`.
  The contract is `src/draco_insomnis/agent/openapi.json` (OpenAPI 3.1).

```sh
sudo install -d -m 700 /etc/draco && sudo cp packaging/agent.example.json /etc/draco/agent.json   # set "roots"
sudo cp packaging/draco-agent.service /etc/systemd/system/ && sudo systemctl enable --now draco-agent
sudo python3 -m draco_insomnis.agent status                  # the dashboard summary
sudo python3 -m draco_insomnis.agent scan                    # one pass now; exit 1 if something is found
sudo python3 -m draco_insomnis.agent quarantine list
sudo python3 -m draco_insomnis.agent quarantine add /srv/uploads/x.php --by ana
sudo python3 -m draco_insomnis.agent quarantine restore <id> --by ana
sudo python3 -m draco_insomnis.agent verify                  # the sealed record
curl --unix-socket /run/draco/agent.sock -H "Authorization: Bearer $(sudo cat /etc/draco/agent.token)" \
     http://localhost/api/v1/dashboard/summary
```

## Several processes

The default `MemoryStore` serves one process. With several workers or servers, give every one the
same `store`: any object with `bump(key, ttl) -> int`, `get(key)`, `set(key, value, ttl)` (ttl 0 = for
good) and `delete(key)`. With Redis that is `INCR` + `EXPIRE NX`, `GET`, `SET EX` and `DEL`. The keys
are the same as in the JavaScript edition, so a Node and a Python app can share one block list.

## Tests

```sh
cd python
PYTHONPATH=src python -m unittest discover -s tests -p "test_*.py"   # the engine, shared vectors
pip install fastapi uvicorn python-multipart flask django
PYTHONPATH=src python tests/e2e_frameworks.py                         # real FastAPI, Flask and Django
docker build -t draco-clamd:test ../tests/e2e/clamd && docker run -d -p 127.0.0.1:3310:3310 draco-clamd:test
PYTHONPATH=src python tests/e2e_clam.py tcp://127.0.0.1:3310          # a real clamd with test signatures
PYTHONPATH=src python tests/e2e_agent.py tcp://127.0.0.1:3310         # Draco Agent, the DRA-* gate
```
