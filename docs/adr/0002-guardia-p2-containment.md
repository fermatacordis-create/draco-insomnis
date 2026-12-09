# ADR 0002 — Guardia P2: contain what Integrity finds (block, quarantine, restore, delete with a copy)

> Editorial note: this module was approved under the name «Guardia». Since ADR 0016 its current name is «Vigía».

- **Status:** accepted by the owner, 2026-11-29; implemented in Draco Insomnis 0.1.49 (#126–#131)
- **Scope:** Draco Insomnis for WordPress (standalone and bundled in OPNV WP). Other CMS editions and the server edition come later.
- **Inputs:** proposals from other assistants (remediation lifecycle, quarantine, virtual block, recovery package, RBAC/API/test plans, a first ADR-0002 draft), checked against Draco 0.1.48 and ADR 0001.

## 1. Context

Guardia (ADR 0001) is read only by design: it watches eight kinds of items (`admin`, `plugin`, `mu_plugin`, `dropin`, `critical`, `upload_php`, `cron`, `core`), keeps one row per item with its state (`present`, `missing`, `reappeared`) and an observation history, and reports what is new, changes or comes back. Once a finding is shown, the administrator can only mark the list as reviewed or reset it. Removing a suspicious file still means FTP or the hosting file manager, with no copy and no record.

The first draft said Guardia detects malware, exposure and insecure settings. It does not: exposure checks are a later ADR (0003), and Guardia has no malware signatures beyond the dangerous-call check on PHP files in uploads.

## 2. Two facts that shape the design

1. **Draco does not see a direct request to a PHP file.** A request to `/wp-content/uploads/x.php` is executed by the web server without loading WordPress, so a block decided in Draco's PHP code never runs. A block has to be written where the web server reads it: a Draco section in `.htaccess` (Apache, LiteSpeed — all of the owner's sites). On nginx `.htaccess` is ignored; Draco must find that out by asking for the blocked URL and say so.
2. **A block does not stop a file that PHP loads on its own.** A mu-plugin, a drop-in or a file included by another one runs on every request even if its URL answers 403. For those, only quarantine helps.

## 3. Decision

### Which findings get which actions

| Kind | Block | Quarantine | Delete (from quarantine) |
|---|---|---|---|
| `upload_php` (PHP file in uploads) | yes | yes | yes |
| `core`, file that is not part of WordPress | yes | yes | yes |
| `core`, modified core file | no | no | no — action: **replace with the official copy** from wordpress.org, after keeping the current one as in quarantine |
| `mu_plugin`, `dropin` | no (useless, see §2.2) | yes | yes |
| `critical` (`wp-config.php`, `.htaccess`, root `index.php`) | no | no | no — the site would stop; show what changed, nothing else |
| `admin` | no | no | no — existing tool: Login → privileged accounts lock |
| `plugin`, `cron` | no | no | no — later ADR (deactivate plugin, unschedule task) |

The first draft asked that *every* finding can be blocked and quarantined (its AC-001/AC-002). That is not possible without breaking sites, so this table replaces it.

### States

The detection states of ADR 0001 stay as they are. Remediation is a **separate field** on the item (`varchar`, no `ENUM`, as in ADR 0001):

`none` → `blocked` → `quarantined` → `deleted`, and `quarantined` → `restored` (back to `none`). A block can be lifted (back to `none`).

- A quarantined or deleted item is recorded as **removed by an administrator**, not as `missing`: if the same file appears again, it is reported as a reappearance at once (that is the persistence signal ADR 0001 is about), and restoring it from quarantine is *not* a reappearance.
- «Ignore» is the existing «mark as reviewed»; no new state.

### Block

- Writes one line per blocked path inside a `# BEGIN Draco Guardia` / `# END Draco Guardia` section of the `.htaccess` in the web root (exact path, no patterns), and keeps a copy of the previous `.htaccess` first.
- Then requests the blocked URL from the site itself, with a test token as the WAF test does, and records whether it answers 403. If it does not (nginx, rules not read), the screen says «the block does not work on this server: use quarantine».
- Lifting the block removes the line and checks again.

### Quarantine

- The file is moved **out of the web root** when Draco can write there (the folder above it on most hosts); otherwise into `wp-content/uploads/draco-quarantine/<random>/`, protected by its own `.htaccess` deny and `index.php`, with the file renamed to `<sha256>.quarantined` and mode `0600`.
- Recorded on the item: original path, size, permissions, sha256, time and the administrator who did it.
- **Restore** only if the stored sha256 still matches and the original path is free; same permissions; recorded the same way.

### Copy before deleting («recovery package»)

- Delete is offered **only for a quarantined file**, never directly (draft P1, kept).
- Before deleting, Draco builds a ZIP: the file, a `manifest.json` (original path, sha256 of every entry, Draco and WordPress versions, times) and the item's observations. The administrator downloads it; the delete button stays disabled until the download happened in this session. Draco then removes the quarantined file and keeps the manifest.
- No signature: there is no key to sign with that an attacker on the same site could not also use. The manifest's hashes detect accidental damage, which is what a restore needs.
- No database rows are touched in this ADR. Database clean-up and «dependency clean-up» (options, cron entries pointing to the file) are out of scope until quarantine has run on real sites.

### Automatic actions

- **Automatic delete: never** (draft P5, kept).
- **Automatic quarantine: no** in this ADR.
- **Automatic block: optional, off by default**, and only for a *new* PHP file in uploads whose name or content matches a known web shell (c99, r57, WSO, b374k, alfa…: the same list as the WAF's probe rule) **and** that contains dangerous calls. The draft's «Trust Score < 10» condition is dropped: there is no Trust Score (ADR 0001).

### Who can do it, and the record

- WordPress administrators (`manage_options`), from the Integrity screen, each action a POST with a nonce. No public REST API, no new roles, no four-eyes approval (ADR 0001: no consumer, more attack surface; most sites have one or two administrators).
- When Draco's login MFA is on, **delete** and **turning automatic block on** ask for the e-mail code again.
- One lock per item (an atomic `add_option` with an expiry), so two administrators cannot quarantine or restore the same file at once.
- Every action goes to Draco's existing log and the Integrity history (`guardia:block`, `guardia:unblock`, `guardia:quarantine`, `guardia:restore`, `guardia:replace_core`, `guardia:delete`), with user, time and result. No separate audit table.

### Uninstalling Draco

Removes its `.htaccess` section. Quarantined files are **not** deleted: the uninstall screen says where they are.

## 4. What was dropped from the proposals

Public REST API and OpenAPI; JWT; five roles and double approval; idempotency-key and resource-lock tables; Trust Score; database and dependency clean-up; signed recovery packages; «honeypot» answers for blocked paths; retention periods per severity (nothing is purged automatically, so there is nothing to expire). Most can come back when there is a consumer for them (for example, OPNV or the MiniPC console driving several sites).

## 5. Acceptance

1. Each action in the table works on the kinds marked «yes» and is not offered on the others.
2. A block is checked by a real request; on a server that ignores `.htaccess` the screen says so.
3. Restore refuses a file whose sha256 changed and a path that is taken.
4. Delete is impossible without a quarantined file and a downloaded package.
5. A file that comes back after quarantine or delete is reported as a reappearance; a restore is not.
6. Automatic block is off after install and only fires on the web-shell rule.
7. Every action is in the log with user, time and result.
8. Unit tests for the pure parts (table of allowed actions, state changes, manifest, web-shell rule) without WordPress, as Guardia's `Diff`; an integration test on the vox lab for block (403 checked), quarantine, restore and delete.

## 6. Delivery

1. Remediation field, allowed-actions table and log events.
2. Quarantine and restore.
3. Block in `.htaccess` with the check request.
4. Replace a modified core file with the official copy.
5. Package and delete.
6. Optional automatic block.

Each step is a pull request; the first release that ships them keeps them behind the Integrity screen only.

## 7. Implementation notes (0.1.49)

Where the code differs from the text above:

1. The restore action is `restore_file` in the tables and the log: `restore` already meant «back with a restored backup» (`Diff::RESTORE`).
2. Automatic block also acts on a PHP file in uploads that **comes back** after being removed, not only on a new one: a reappearance is the persistence case Guardia exists for. It never acts on the baseline or on a restored backup.
3. LiteSpeed reads a changed `.htaccess` about a second later, and notices the change by its modification time in whole seconds: the block check asks for the probe for up to 6 seconds, and two writes in the same second get a later time.
4. The e-mail code (delete for good, switching automatic block on) is one helper, `Guardia\Confirm`: per administrator and purpose, 15 minutes, 5 tries.
