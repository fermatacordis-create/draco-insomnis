# ADR 0014 — Server edition: a web set-up that deletes itself

- **Status:** implemented on `feature/draco-wizard-v1`, 2026-12-08. The requirements are the owner's «Baseline Wizard Draco v1» (frozen on 2026-12-08); this ADR records how they were built, and the decisions the baseline left to the implementation.
- **Scope:** Draco Insomnis Server (`server/`). Not the CMS editions, which have their own settings pages, and not shared hosting without root, where Draco Server cannot be installed. The set-up configures a Draco that is already installed; it does not install it.

## Context

Draco Server has no panel: everything is `sudo draco set …`. The owner wants people who do not use a terminal to set it up from the browser, uploading a file by FTP or the file manager. The file must disappear when they press «Save and close», and next time they upload it again together with a key they received by e-mail at three addresses.

Two facts of the code shaped the implementation:
- `/etc/draco-insomnis/draco.ini` belongs to root. A web request runs as the site's PHP user and cannot write it.
- The guard (`guard.php`) already runs before every PHP script on the server, through `auto_prepend_file`.

## Decision

### The uploaded file is a ticket, not the set-up

`wizardsetupdraco-<suffix>.php` holds no code of the set-up. Its only content is `http_response_code(404); exit;` and an Ed25519 signature of Draco Insomnis. The set-up itself is part of the installed package (`server/src/Wizard*.php`).

When a request's `SCRIPT_FILENAME` is named like a ticket, the guard answers it and stops. The uploaded file never runs. So:
- the signature is checked by Draco, never by the file itself, as the baseline asks;
- a fake «configurator» can do nothing on a server with Draco: a changed or unsigned ticket gets a 404 and is deleted;
- the set-up's code updates with the package, and the ticket never changes;
- on a server without Draco the ticket answers 404 and nothing else.

The suffix has at least 16 lower-case letters and digits (82 bits). `server/wizard/download.html` saves the ticket with 20 random characters chosen in the browser, so each download has its own name. The ticket travels inside that page, so serving it needs no PHP. `bin/sign-wizard.php` signs the ticket with the private key in `~/.config/draco-insomnis/wizard-signing.key`, which never goes into the repository. The public half is `WizardFiles::PUBLIC_KEY`. The signed text uses LF line ends, so an FTP upload in ASCII mode does not break it.

### Who does what

| | the site's PHP user (guard, `Wizard`) | root (`draco wizard run`, `WizardRoot`) |
|---|---|---|
| when | every request for the ticket | systemd timer every 15 s (`draco-insomnis-wizard.timer`); cron every minute without systemd |
| reads | ticket, `draco-llave.php`, `.draco-huella.php`, draco.ini | the requests in `/var/lib/draco-insomnis/u<uid>/wizard/` |
| writes | its state, the mail queue, the requests | `[site:<host>]` in draco.ini, `.draco-huella.php`, `wizard-sites.json`, the status for the page |
| deletes | the ticket and the key, when it may | the ticket and the key, always: done, closed or expired |

The queue (the baseline's annex):
- **Format:** JSON files `req-<id>-<kind>.json` with `kind` = `apply`, `mail` or `sweep`. Each carries an HMAC-SHA256 with the folder's own secret (`u<uid>/secret`), which only that PHP user and root can read. They are written aside and renamed, so root never reads half of one.
- **States:** the page's `step` goes `start` → `settings` → `codes` → `applying` → done. Root's answer is `<id>.status.json`, which says `ok` (with the test result) or the reason it refused. The page refreshes every 3 s while it waits, and after 3 minutes says the timer has not answered.
- **Locking:** every request takes `flock()` on `<id>.lock` for the whole read-modify-write. Two «Start» presses at once cannot both win, and the attempt counter cannot be raced.

### What root checks again (nothing in a request is trusted)

- `u<uid>` must be owned by that uid. The state folder is `1733`, so anyone can create a folder in it.
- The request must carry that folder's HMAC.
- The ticket must still be there, be a plain file and not a link, and its signature must check.
- Only `waf_mode`, `pace_mode`, `headers`, `hsts`, `admin_ips`, `lang` and `notify` are written, each with the values the form can send, and only in `[site:<host>]`. Global settings stay command line only, as the baseline asks.
- **A host belongs to the PHP user that set it up first** (`wizard-sites.json`, root only). Another uid is refused until `sudo draco wizard forget <host>`.
- **Host spoofing:** a ticket is only reachable through the vhost that serves its folder, so a `Host:` header naming another real site of the server is routed to that site's folder, where the ticket is not.
- The fingerprint is written with a name nobody can have prepared (`fopen 'x'`) and renamed over the old one. A link left at `.draco-huella.php` is replaced, never followed.

### Decisions the baseline left open

- **Claim with a button.** The first visit shows a «Start» button, and the session is claimed by the POST that button sends. Link previews and scanners that only GET cannot take the set-up away from its owner.
- **The session** is a `__Host-` cookie (Secure, HttpOnly, SameSite=Strict) tied to the visitor's address, as Draco resolves it with `proxy_header` and `trusted_proxies`. There is a CSRF token on every form, renewed on every page, so an old form sent again is refused. A POST whose `Origin` is another site is refused too.
- **HTTPS:** `$_SERVER['HTTPS']`, or `X-Forwarded-Proto: https` only when `proxy_header` is set and the connection comes from a trusted proxy (`Request::fromTrustedProxy`, the same trust as the visitor's address). The certificate is the business of whatever terminates TLS.
- **Expiry:**
  - 15 minutes idle or one hour in all, counted from the first time the ticket is seen;
  - a ticket whose `ctime` (the upload time, which FTP clients cannot set back) is more than an hour old when first opened is too old, so a ticket forgotten on the server for months cannot be claimed;
  - PHP has nothing that waits, so the first request after expiry deletes the ticket, and root's timer deletes it even if nobody comes back.
- **Attempts:** five, counting both wrong or missing keys and wrong codes. At the fifth the ticket and the key go.
- **Key and fingerprint:**
  - the key is 256 random bits;
  - its fingerprint is Argon2id where PHP has it, else HMAC-SHA256 with the folder's secret;
  - both files are PHP that answers 404, and the guard also answers 404 for them before they run;
  - the authoritative fingerprint sits next to the ticket, where the owner can delete it by FTP to start afresh; root keeps a copy in `wizard-sites.json` as a record.
- **Three addresses:**
  - mandatory and all different;
  - each gets its own 6-digit code and `draco-llave.zip` (stored without compression and without a password, written without ZipArchive);
  - «Save and close» needs the three codes, and each code works once;
  - the three become `notify`, which now accepts a list.
- **Mail** goes through the edition's mailbox when `smtp_host` is set (queued, sent by root's timer), else through PHP's `mail()`. If neither sends, the set-up says so and does not go on. `Smtp` and the queue now carry attachments; plain messages are unchanged.
- **Test after applying:** root sends Draco's harmless test request (`TestProbe`) to `https://<host>/`. If the server cannot reach its own site, the page says Draco is on all the same.
- **After «Done»** root leaves the ticket for two minutes, so the page can show «Done». Then it deletes it, if the page did not already.

## Consequences

- **Requirements:**
  - PHP with sodium (bundled since PHP 7.2; without it the ticket answers 503 with that reason);
  - HTTPS in front of the site;
  - the systemd timer, or a cron line;
  - mail that leaves the server.
- **New CLI commands:**
  - `draco wizard` lists the sites set up this way and the open set-ups;
  - `draco wizard run` is what the timer runs;
  - `draco wizard forget <host>` removes a host's binding and fingerprint.
- **Limit:** sites of different owners that share both one PHP user and one folder cannot be told apart. That is already true of everything else such sites share.
- **Tests:**
  - `tests/unit/ServerWizardTest.php` covers the 14 cases of the baseline on the classes;
  - `tests/e2e/server-wizard.sh` runs the same cases on nginx with PHP-FPM and on Apache with mod_php, with the `.deb` installed (CI job «Server edition»).
