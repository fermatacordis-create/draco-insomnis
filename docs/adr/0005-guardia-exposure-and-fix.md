# ADR 0005 — Guardia: what the site shows to the web (exposure checks) and «Fix»

> Editorial note: this module was approved under the name «Guardia». Since ADR 0016 its current name is «Vigía».

- **Status:** implemented in 0.2.3, 2026-11-30 (#145 core, #146 checks and «Fix», translations in the release); accepted by the owner on 2026-11-29
- **Scope:** Draco Insomnis for WordPress (standalone and bundled in OPNV WP)
- **Inputs:** the «exposure detectors» EXP-001 to EXP-007 proposed by another assistant, checked against Draco 0.2.2 (`Firewall\Waf`, `Firewall\Versions`, `Guardia\Block`, `Guardia\BlockRules`, `Guardia\Quarantine`, ADR 0002 and 0004). The security score (SPS) that would read these findings is a later ADR.

## 1. Context

Guardia looks at the site from the inside: files, accounts, the database. What an attacker's robot sees first is the outside: a `.env` or a `.git` folder left in the web root, a `backup.zip` or `db.sql` anyone can download, a folder that lists its files, the user names, the versions. Draco already refuses some of these **when the request reaches WordPress** (the firewall's «files that must never be public», «hide user list», «hide versions»), but a file that exists is sent by the web server without loading WordPress: no PHP rule sees it. The only way to know is to ask the site from outside, as a robot would.

## 2. Decision

### 2.1 The checks (new Guardia kind `exposure`)

Run inside Guardia's scan (a slice of the same job), as requests from the site to itself. Each check decides by **what comes back**, never by the status code alone: a 403 or a soft-404 page from Draco's firewall, the host or a CDN must not look like an exposure, and a 200 «not found» page must not either.

| Check | Request | Exposed when | Level |
|---|---|---|---|
| `env` (EXP-001) | `/.env` | 200 and at least two `NAME=value` lines, not HTML | high |
| `git` (EXP-002) | `/.git/HEAD`, `/.git/config` | `ref: refs/…` or a commit hash; `[core]` | high |
| `backup` (EXP-003) | each file **found on disk** in the WordPress folder or `wp-content` whose name looks like a copy (`.sql`, `.sql.gz`, `.zip`, `.tar`, `.tar.gz`, `.tgz`, `.gz`, `.bak`, `.old`, `.orig`, `.swp`, `~`, copies of `wp-config.php`) | its first bytes come back: a ZIP, gzip or tar header, SQL (`CREATE TABLE`, `INSERT INTO`, dump headers), or PHP source shown as text | high |
| `listing` (EXP-004) | `/wp-content/uploads/` and this month's folder | «Index of /» | medium |
| `users` (EXP-006) | `/?author=1` (no redirects followed), `/wp-json/wp/v2/users` | a redirect to `/author/<name>/`; a JSON list with `slug` | medium |
| `version` (EXP-007) | the home page, `/readme.html` | a `generator` tag with a version; `X-Powered-By` with the PHP version; `readme.html` served | note (readme: medium) |
| `readme` of plugins (EXP-007) | Draco's own `readme.txt` (where the plugin is: also inside OPNV), which stands for every plugin's and theme's | 200 with a `=== Name ===` header and `Stable tag:` or `Requires at least:`, not HTML | medium |

- Backups are found on disk first (names guessed from a list would miss most and cost requests); at most 20 files, the first 8 KB of each answer.
- EXP-005 («does PHP run in uploads?») is **not** done: it writes a file into the site to find out. Guardia already reports every PHP file in uploads.
- The requests carry a signed header (`X-Draco-Check`, HMAC with the site's secret, valid one minute). Draco's firewall lets them through **without logging or counting** them, or the scan would put the server's own address on the block list. Nothing leaves the site: the requests go to its own address.
- If the site cannot ask itself (loopback refused), the kind is partial: known findings do not turn into «gone», and the screen says so.
- The first time exposure is checked on a site that already had a baseline, what it finds is its baseline (as for core, plugin files and the database).

### 2.2 «Fix» (Corregir)

Every exposure finding offers the action that removes it, checked by asking again, undone at once if the check still finds it, and undoable later:

| Finding | Fix | Undo |
|---|---|---|
| `.env`, `.git`, `readme.html` | **Block access**: an exact-path rule (a folder rule for `.git/`) in Guardia's `.htaccess` section (ADR 0002) | lift the block |
| a plugin's `readme.txt` | **Block access**: one rule for the `readme` and `changelog` (`.txt`, `.md`) of every plugin and theme, in any folder below them: `RewriteRule (^\|/)(plugins\|themes)/.+/(readme\|changelog)\.(txt\|md)$ - [F,L,NC]` | lift the block |
| backup file | **Block access**, or **Move to quarantine** (out of the web root; download a copy and delete for good, as any quarantined file) | lift / put back |
| folder list | **Fix**: `Options -Indexes` in Guardia's section | undo |
| user names | **Fix**: switch on «Hide the list of user names» — and the firewall, in log-only mode, if it was off, since that option lives in it | the previous settings come back |
| versions | **Fix**: switch on «Hide versions», which now also removes `X-Powered-By` from WordPress's answers | the previous setting comes back |

- On nginx (no `.htaccess`) a block cannot work: Draco says so and shows the line to add to the server.
- A fix is recorded like every Guardia action (`guardia:block`, `guardia:fix`, `guardia:unfix`…), sealed (ADR 0004). New remediation value `fixed`.
- A fixed finding that shows again (another plugin rewrote `.htaccess`, someone switched the option off) is reported as a reappearance and can be fixed again.

### 2.3 Not done

- No automatic fix: each one is a button.
- No checks of other sites, ports or the server's software versions beyond what the site's own answers say.

## 3. Acceptance

1. Each check finds a real exposure and does not mistake a 403, a 404 or a «not found» page answered with 200 for one (unit tests on the answers).
2. The scan's requests are not logged or counted by Draco's firewall.
3. Each fix is checked by asking again and undone when it does not work; each one can be undone from the screen.
4. Tested on a real Apache with `.htaccess` (Docker), not only with PHP's built-in server.

## 4. Delivery

1. This ADR and the pure core (answer rules, the `.htaccess` folder rule and `Options -Indexes`, the allowed-actions table).
2. The checks in the scan, the firewall pass and the screen.
3. «Fix» and its undo.
4. Release (texts in every language, readme, privacy page) and OPNV WP.

## 5. Implementation notes (0.2.3)

1. Steps 2 and 3 went in one pull request: the buttons need both.
2. The home page is read up to 64 KB (other answers 8 KB): block themes print a lot of CSS in `<head>` before the generator tag.
3. The anti-copy pace limit skips the signed checks too, but its closing of the content API does not: the users route answered 401 by anti-copy is correctly «not exposed».
4. A fixed or blocked exposure is no longer seen, so its undo is listed under «Switched off by Guardia»; the baseline card shows only what is still there.
5. One fix may clear several findings (`Options -Indexes` covers every folder; hiding user names covers both checks): the others are «gone» on the next scan, and seen again when the fix is undone.
6. Tested on the official `wordpress:php8.3-apache` image with folder lists on and the firewall in block mode: all ten exposures found, all eight fixes checked, the server's own address never blocked.
