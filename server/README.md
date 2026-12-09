# Draco Insomnis Server

The Draco Insomnis firewall in front of **every PHP site on a server**, whatever it runs: WordPress, Drupal, Joomla, Moodle, PrestaShop, MediaWiki, TYPO3, Magento, phpBB, Nextcloud or your own code. It loads before every PHP script through `auto_prepend_file`, so no site needs a plugin.

What it does, with the same engines as the CMS plugins:

- **Firewall:** SQL injection, file inclusion, path traversal and scanner rules. Starts in `log`; switch to `block` when the log looks right.
- **Block list:** addresses and ranges, for days or forever. A blocked address may still read the site, but cannot post or use the login and sign-up pages. Five attacks in 10 minutes block an address automatically.
- **Country filter** (off by default): DB-IP Lite (CC BY 4.0), downloaded once and refreshed monthly. Looked up on your own server, so no address is sent anywhere.
- **Anti-copy pace limit** (off by default) for pages a person reads. Your own addresses and search engines verified by DNS are never limited.
- **Security headers** (off by default). It never sends a header the application already sends.
- **Review requests:** the block page lets a person explain what they were doing. You decide with `draco reviews`.
- **Uploads through ClamAV** (off by default, needs clamd on the server): every uploaded file is checked before the site sees it, and `draco scan` checks a folder.

It does not judge sign-up forms: each application has its own. The CMS plugins do that, and they can run on the same server, also in another version: the server edition keeps its engines in a namespace of its own (since 0.1.46).

## Install (Debian 11+, Ubuntu 22.04+)

```sh
sudo apt install ./draco-insomnis-server_0.1.17_all.deb
sudo draco enable          # loads it in every PHP-FPM / Apache PHP and reloads them
sudo draco test https://example.com/
sudo draco set waf_mode block
```

RHEL, AlmaLinux, Rocky, Fedora: `sudo dnf install ./draco-insomnis-server-0.1.17-1.noarch.rpm`, then `sudo draco enable` (the package labels its folder for SELinux). To get the review e-mail from PHP under SELinux: `setsebool -P httpd_can_sendmail 1`.

Other Linux (PHP 8.0+ with pdo_sqlite): unpack the `.tar.gz` and run `sudo sh install.sh`, then `sudo draco enable`. Where `draco enable` finds no PHP, add `auto_prepend_file = /usr/share/draco-insomnis/guard.php` to your php.ini.

## Docker: an add-on for PHP containers

`ghcr.io/fermatacordis-create/draco-insomnis` is not an app of its own but an add-on for any container built on the official PHP images. That includes `php:*-apache` and `php:*-fpm`, and the official `wordpress`, `drupal`, `joomla`, `mediawiki`, `nextcloud` and `matomo` images.

**A. Inside your image**: two lines in your Dockerfile.

```dockerfile
FROM wordpress:php8.3-apache
COPY --from=ghcr.io/fermatacordis-create/draco-insomnis:latest /draco /opt/draco
RUN sh /opt/draco/install-docker.sh        # ENV DRACO_WAF_MODE=block etc. before it set the first settings
```

Then use `docker exec <app> draco status`, `draco set waf_mode block`, `draco reviews`… To keep the settings and the evidence when the container is replaced, put `/etc/draco-insomnis` and `/var/lib/draco-insomnis` on volumes.

**B. Without rebuilding**: a `draco` service fills a volume. The app mounts it at `/opt/draco` and adds `PHP_INI_SCAN_DIR=":/opt/draco/conf.d"`. See [docker/docker-compose.example.yml](docker/docker-compose.example.yml). The commands are `docker compose exec app php /opt/draco/share/bin/draco …`. A new image tag updates the files and keeps `draco.ini` and the evidence.

## CrowdSec

Draco and [CrowdSec](https://crowdsec.net) help each other.

- **CrowdSec → Draco.** Run `cscli bouncers add draco`, then `draco set crowdsec_lapi_url http://127.0.0.1:8080` and `draco set crowdsec_api_key <key>`. CrowdSec's bans on addresses and ranges become Draco blocks: a banned address can read but cannot post or log in. Draco copies them at most once a minute, so a page never waits for CrowdSec. Administrators' addresses are never imported. Lifting a ban in CrowdSec lifts it in Draco.
- **Draco → CrowdSec.** Run `draco set crowdsec_log 1`, then copy the files from `/usr/share/draco-insomnis/crowdsec`: `draco-insomnis-raw.yaml` goes to `parsers/s00-raw/`, `draco-insomnis-logs.yaml` to `parsers/s01-parse/`, `draco-insomnis-attacks.yaml` to `scenarios/`, and `acquis-draco.yaml` to `acquis.d/`. Reload CrowdSec once the sites have had their first visits, because it only watches folders that already exist. An address that Draco stops 5 times in a short while then gets a CrowdSec ban, and CrowdSec's other bouncers (firewall, nginx…) apply it to the whole server.

`draco crowdsec` shows the state, and `draco crowdsec sync` syncs now.

## ClamAV

With [ClamAV](https://www.clamav.net) on the server, Draco sends every uploaded file to it before the site sees it. That covers form attachments, media and plugin ZIPs. ClamAV needs about 1.3 GB of memory for its signatures, so it suits a VPS or a server of your own, not a small one. Draco never installs it.

```sh
sudo apt install clamav-daemon     # clamd + freshclam (signatures updated by itself)
draco clam                         # is clamd there, how old are its signatures
sudo draco set clam_mode log       # write down what ClamAV finds, let it through
sudo draco set clam_mode block     # refuse the request (403) when ClamAV finds something
```

- **Finding clamd:** Draco looks for `/var/run/clamav/clamd.ctl` (Debian, Ubuntu), `/run/clamd.scan/clamd.sock` (RHEL) and `127.0.0.1:3310`. For a clamd in another container, set `clam_socket` to `tcp://clamav:3310`.
- **How files reach ClamAV:** they are streamed to clamd, so clamd needs no permission on the sites' folders.
- **What is always let through:** if clamd does not answer, uploads go through (written down once an hour). A file over 25 MB, clamd's own limit, goes through unscanned.
- **Archives:** ClamAV looks inside ZIP files.

`draco scan /var/www` sends every file under a folder through clamd and lists what it finds. It moves nothing: look at each file before removing it, because ClamAV can be wrong. It exits with 1 when something is found and with 2 when there is no clamd, so it can run from a timer. `--json` gives the result as JSON.

## Mail

Without settings, the review requests and `draco report --send` leave with PHP's `mail()`. To send them
through a real mailbox, set it in `/etc/draco-insomnis/draco.ini` and save its password apart:

```sh
sudo draco set smtp_host smtp.example.com
sudo draco set smtp_user alerts@example.com     # also the sender, unless smtp_from is set
sudo draco mail password                        # asked without echo, kept in smtp-password (root, 0600)
sudo draco mail test you@example.com
```

`smtp_secure` is `tls` (STARTTLS, port 587, the default), `ssl` (465) or `none`, which is only allowed for a
relay on the same machine. The PHP users never see the password: a site leaves its message in its own
state folder and the `draco-insomnis-mail.timer` unit sends it within a minute as root. A message that
keeps failing is dropped after three days; `draco mail` shows what waits and the last error.

## Set up a site from the browser (no terminal)

Once Draco Server is installed and enabled, whoever looks after a site can set up Draco for it with no
terminal, using only FTP or the file manager:

1. Download the set-up from `download.html` (shipped with each release). Each download gets its own
   random name, `wizardsetupdraco-<random>.php`.
2. Upload it to the site's folder and open it with **https://**. Plain HTTP gets «not found». Behind a
   proxy, set `proxy_header` so that its `X-Forwarded-Proto` counts.
3. Press «Start». Whoever presses it first keeps the set-up; any other browser gets «not found».
4. Choose the settings. Everything starts in «log». Give three e-mail addresses: each receives a
   code and `draco-llave.zip`, which holds the key.
5. Type the three codes and press «Save and close». The set-up file and the key are deleted from the
   server.

To change something later, upload a new set-up file together with the `draco-llave.php` from the
e-mail. If the key is lost, delete `.draco-huella.php` from the site's folder: the next set-up starts
afresh, with a new key.

How it works:
- The uploaded file holds no code, only a signature: Draco's guard answers for it.
- The set-up closes after 15 minutes without use, after one hour in any case, and after five wrong
  keys or codes.
- It changes only that site's `[site:<host>]` section of `draco.ini`. Root's
  `draco-insomnis-wizard.timer` writes it.

`sudo draco wizard` lists the sites set up this way, and `sudo draco wizard forget <host>` starts one
afresh. Details: [ADR 0014](../docs/adr/0014-server-web-setup.md).

## Everyday commands

```text
draco status                 what is on, and what was stopped in 7 days, per PHP user
draco events | blocks        last attempts | blocks in force
draco evidence <ip>          everything from one address, for an abuse report
draco block <ip|range> [7|15|30|90|0] [reason]      draco unblock <id>
draco reviews [<id> --approve=1|7|30|0 | --deny | --attacker]
draco set <key> <value> [--site=example.com]          draco get [key]
draco clam                   ClamAV: is clamd there, how old its signatures are, what uploads it stopped
draco scan <folder> [--json] every file through clamd; exit 1 if something is found
draco mail [test <addr>|password|flush]   mail through a real mailbox (see Mail)
draco wizard [run|forget <host>]          the web set-up (see Set up a site from the browser)
draco disable                stop loading it (the package also does this on removal)
```

Settings live in `/etc/draco-insomnis/draco.ini`. A `[site:example.com]` section overrides them for one site and its subdomains.

## Check your own site from outside

`draco audit https://your-site --mine` asks your site for files and tools that must never be public
(.env, .git, installers, backups, phpMyAdmin, logs such as `error_log`) and says what each answer means:

- **protected**: refused (401 or 403).
- **absent**: not there, but not refused either.
- **EXPOSED**: served to anyone.
- **RAN**: the code ran and failed: an error is not a refusal.
- **review**: a redirect or an odd answer, for a person to look at.
- **BLOCKED**: the site's firewall blocked the address that runs the audit, so it stopped.

These requests look like an attack, and a firewall in block mode (Draco's too: 5 refusals in 10
minutes block the address for 7 days) may block the address that sends them. Before running it, sign
in to the site's dashboard from the same connection (Draco lets the addresses of administrators
through) or add the address to the firewall's allow list. When the site starts refusing a path that
cannot exist, the audit stops, says BLOCKED and exits with 2.

Each answer is compared with the answer to a path that cannot exist, so a site that answers 200 or 403
to everything is not taken for protected. It reads at most 64 KB per path, waits between requests and
never asks for `update.php`. `--json` gives the same as JSON; the exit code is 1 when something is
EXPOSED or RAN. `--mine` is required: asking someone else's site for these files is scanning it.

The firewall now also refuses the installers of a site that is already installed (`core/install.php`,
`wp-admin/install.php`, `wp-admin/setup-config.php`). To install a new site behind Draco, run the
installer with `waf_mode` at `log` or add its path to `except`, then put it back.

## How it keeps sites safe

- **Fails open.** Any error of Draco itself goes to the PHP log, and the request continues.
- **Nothing on the command line.** Cron jobs and CLI scripts are never touched.
- **Separate evidence per PHP user.** Each PHP-FPM pool user writes only its own folder, `/var/lib/draco-insomnis/u<uid>` (mode 0700), with its own secret. One site cannot read another's evidence.
- **Your own `auto_prepend_file` wins.** A site that sets one in `.user.ini` or `.htaccess` (for example, another firewall) replaces Draco there.
- **No passwords stored.** Evidence is kept for 90 days. The daily systemd timer (`draco cleanup`) removes older rows.
