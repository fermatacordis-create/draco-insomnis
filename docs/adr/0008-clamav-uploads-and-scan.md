# ADR 0008 — ClamAV: uploads checked before the application, and «draco scan»

- **Status:** implemented in 0.2.6, 2026-11-30 (#153; translations in the release); accepted by the owner the same day, who chose the scope and the machines; step 6 of the plan agreed on 2026-11-29
- **Scope:**
  - The PHP editions that share `src/Core`: the server edition, WordPress and Laravel.
  - The Python edition (MiniPC) comes in a later step.

## Context

ClamAV is the open-source antivirus. Its daemon, `clamd`, keeps the signatures in memory, about 1.3 GB with the official database. Two facts follow:

- **Shared hosting cannot run it.** Neither the owner's ten WordPress sites on shared hosting nor most WordPress users have a `clamd`.
- **Machines of our own can.** Measured on 2026-11-30, no node had ClamAV.

| Machine | Free memory | ClamAV |
|---|---|---|
| node-01 (the MiniPC) | 11 GB | fits |
| node-02 | 13.7 GB | fits |
| node-04 (the Hub) | 3 GB of 3.8 | would leave little room |
| node-03 | 0.9 GB of 1.9 | cannot run it |

The plan said: «ClamAV for the server edition and the MiniPC, not on shared hosting». It also said to keep light signatures in the plugin and ClamAV in the server edition.

## Decision

1. **One client in the shared core.**
   - `Core\Clam` talks to `clamd` and streams each file to it (`INSTREAM`).
   - `clamd` therefore needs no permission on the sites' folders. The same code works from a PHP-FPM worker, from the `draco` command run as root, and against a `clamd` in another container (`tcp://clamd:3310`).
   - It finds the usual sockets by itself: `/var/run/clamav/clamd.ctl` on Debian and Ubuntu, `/run/clamd.scan/clamd.sock` on RHEL, and `127.0.0.1:3310`.
   - **Draco never installs ClamAV.**
2. **Uploads, before the application sees them.**
   - `Core\UploadScan` takes every uploaded file of a request, nested form fields included.
   - **Modes:**
     - `off` is the default.
     - `log` writes down what ClamAV finds and lets it through.
     - `block` refuses the request with a 403 page that says the antivirus refused a file, with the review form.
   - **Who is checked:** everyone, including administrators and users with the bypass ability, because a stolen account uploads too.
   - **It fails open:**
     - With no `clamd`, the upload passes and nothing is written down. This is the shared-hosting case.
     - With a `clamd` that does not answer, the upload passes and the problem is written down once an hour.
     - A file over 25 MB (clamd's own limit) passes.
     - A request has at most 20 seconds and 20 files.
   - **Archives:** ClamAV looks inside ZIP files, so a web shell inside a plugin ZIP is found.
3. **Where it runs:**
   - **Server edition:** `clam_mode` and `clam_socket` in `draco.ini`. The check runs after the firewall, and works even with the firewall off.
   - **WordPress:** switched on in `wp-config.php` only, with `DRACO_CLAM_MODE` and `DRACO_CLAMD_SOCKET`. There is no screen for it: most sites cannot have it, and a switch that does nothing would mislead.
   - **Laravel:** `DRACO_CLAM_MODE` and `DRACO_CLAM_SOCKET` in `.env`.
4. **`draco clam` and `draco scan`** (server edition):
   - `draco clam` says where `clamd` is, which engine it runs, how old its signatures are (with a warning after 3 days), and which uploads it stopped.
   - `draco scan <folder>` sends every regular file through `clamd`.
     - Symbolic links are not followed, and files over 25 MB are skipped and counted.
     - It moves nothing: the owner decides. `--json` gives the same result as JSON.
     - Exit codes: 1 when something is found, 2 when there is no `clamd`.
5. **Machines (owner's choice):**
   - ClamAV goes on node-01 and node-02 only, once this is released and tested.
   - node-04 is left out: it would have no room left for the Hub.
   - node-03 is left out: it cannot run it.

## Tests

- **Unit tests:**
  - `clamd`'s answers, socket addresses and the `$_FILES` walk.
  - The protocol, including a stream in several chunks, against a stand-in `clamd` (`tests/fixtures/fake-clamd.php`).
- **Laravel** (5 tests, same stand-in):
  - Off by default.
  - `log`.
  - `block` before the application runs.
  - Users with the bypass ability are still scanned.
  - A `clamd` that does not answer lets uploads through.
- **WordPress integration** (3 tests): `log`, `block`, and a socket that does not answer.
- **End-to-end** (`tests/e2e/clam.sh`, 22 checks, also a new CI job):
  - **Setup:** the real ClamAV daemon from Debian with two test-only signatures, the EICAR test file and a PHP «web shell» marker. The official database is not needed, so the CI does not depend on a 300 MB download.
  - **Uploads:**
    - Off lets everything through.
    - `log` writes down what it finds.
    - `block` answers 403 before the application runs.
    - A bad file among several is caught, and so is one inside a ZIP.
    - A clean file passes.
    - With `clamd` stopped, uploads pass.
  - **Commands:**
    - `draco scan` finds the web shell and moves nothing.
    - `--json` counts it.
    - `draco status` shows the mode.

## Not done (later steps)

- **Python edition (MiniPC):** later. ASGI bodies arrive as a stream, so the check belongs where the multipart body is read.
- **Scheduled scans of the sites' folders:** `draco scan` from a timer is the owner's choice per server.
- **Quarantine from `draco scan`:** Guardia already has quarantine for WordPress. For other sites a person decides, because ClamAV's PHP signatures have false positives.
