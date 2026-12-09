# ADR 0004 — Guardia P3: clean up after an intrusion (plugin files, database, accounts, tasks, a sealed record, a second administrator)

> Editorial note: this module was approved under the name «Guardia». Since ADR 0016 its current name is «Vigía».

- **Status:** implemented in 0.2.2, 2026-11-29 (#137 core, #143 plugin files, #139 database, #140 switches, #141 sealed record, #142 second administrator, translations in the release); accepted by the owner the same day
- **Scope:** Draco Insomnis for WordPress (standalone and bundled in OPNV WP). Other CMS editions and the server edition come later.
- **Inputs:** a «policy engine» plan from another assistant (Finding → Policy → Approval → Workflow → Executor, YAML policies, MySQL 8 tables `draco_*`, a worker with retries, idempotency keys, a hash-chained audit log, simulation mode), checked against Draco 0.2.1: `Guardia\Diff`, `Inventory`, `Remediation`, `Quarantine`, `CoreReplace`, `Package`, `Confirm`, `Lock`, `Store` and ADR 0001/0002.

## 1. Context

After ADR 0002 Guardia can contain what it finds in **files**: block a PHP file in uploads, move a file to quarantine, put it back, replace a modified WordPress core file with the official copy, and delete a quarantined file once its copy was downloaded. That covers the first hour after a break-in. It does not clean what an intrusion usually leaves behind:

1. **Plugin files changed or added.** Guardia compares WordPress core with wordpress.org, not plugins. A backdoor added to `wp-content/plugins/<plugin>/` (a modified file, or an extra PHP file next to the real ones) is the most common place after uploads.
2. **Code injected into the database.** A `<script>` pointing somewhere else in posts, pages or text widgets: spam redirects and card skimmers live there and no file scan sees them.
3. **An administrator account the owner did not make.** Guardia reports it (kind `admin`) but offers nothing: the owner has to find it in Users.
4. **Plugins and scheduled tasks.** An active plugin that appeared after the baseline, and a scheduled task with no code behind it, are reported but cannot be acted on from Integrity (ADR 0002 left them «for a later ADR»).
5. **The record of what was done can be edited.** Guardia's observations are plain rows: anyone with the database can delete the line that says a file was restored.
6. **One administrator decides everything.** If that account is stolen, the thief can also delete the evidence.

## 2. What the other plan proposed, and why most of it is not built

The plan's split is right and matches Draco already: **detection produces findings, Guardia decides and acts, Doctor is not the executor**. In Draco a finding is a Guardia item plus its observations (ADR 0001), and the actions live in `Guardia\Remediation` with an allowed-actions table, not in Doctor.

The machinery around it does not fit a WordPress plugin that must run on shared hosting:

| Proposed | Decision | Why |
|---|---|---|
| MySQL 8 tables `draco_incidents`, `draco_findings`, `draco_policy_decisions`, `draco_execution_jobs`, `draco_idempotency_keys`… with foreign keys and JSON columns | **No.** Guardia's two tables stay; new columns only | `dbDelta` does not do foreign keys; many hosts run MariaDB 10.x or MySQL 5.7; ADR 0001 already chose varchar states and no JSON columns |
| YAML policies (`WEBSHELL_001`, …) read by a `YamlPolicyRepository` | **No** | PHP has no YAML parser by default; the «policy» is the allowed-actions table in `Remediation`, tested as code |
| A worker that locks rows with `SELECT … FOR UPDATE`, retries with exponential back-off | **No** | No long-running process on shared hosting; every action is one admin request. The existing per-item lock (`Guardia\Lock`) and the «only if the row still has the remediation this action starts from» update already stop double execution |
| Idempotency keys `sha256(incident + action + target)` | **Already covered** | An action that already ran is not offered again (the item's remediation changed); a stale form is refused by `Store::remediate()` |
| Incident states OPEN → ANALYZING → SIMULATED → APPROVAL_PENDING → … | **No** | Detection state + remediation field (ADR 0002) say the same with two columns |
| «Simulation mode» | **Replaced** | Nothing is automatic except the web-shell block of ADR 0002; every cleaning action shows exactly what it will change before it runs (the fragment to remove, the file to replace, the account to demote) |
| Hash-chained audit log | **Yes** (§3.5) | Cheap, and it answers point 5 |
| Two signatures for dangerous actions | **Yes, optional, off by default** (§3.6) | It answers point 6; most sites have one or two administrators, so it cannot be forced on |

## 3. Decision

### 3.1 Plugin files against wordpress.org (new kind `plugin_file`)

- For every installed plugin (active or not) Guardia asks `https://downloads.wordpress.org/plugin-checksums/<slug>/<version>.json`: the list of files of that release with their SHA-256 (and MD5), plus `source`, the folder of that release in the official repository. Cached on disk per plugin and version, like the core checksums. Only the slug and version are sent.
- A plugin wordpress.org does not know (premium, custom, a fork) answers 404: it is **listed once as «not checked»** in the scan summary, never reported as suspicious.
- Findings, read a slice at a time like core files:
  - **modified**: a file of the release whose SHA-256 differs (PHP, JavaScript and `.htaccess` only: a changed readme is not a threat), fingerprint `modified:<sha256>`, high.
  - **not part of the plugin**: a PHP file inside the plugin's folder that the release does not have, fingerprint `extra`, high when it has dangerous calls, otherwise medium.
- Actions:
  - modified → **replace with the official copy**: Draco downloads that one file from `source` (plugins.svn.wordpress.org), uses it only if its SHA-256 is the one in the checksums, keeps the modified file in quarantine first (as `replace_core` does). Undo: «Put back» from quarantine.
  - not part of the plugin → **block** and **quarantine**, as a PHP file in uploads.
- Themes are not checked: wordpress.org publishes no checksums for them.

### 3.2 Code injected into the database (new kind `db`)

- **Where it looks:** the content of posts of every type except revisions (`post_content`), the text and HTML widgets (`widget_text`, `widget_custom_html`, `widget_block`) and the site's address options (`siteurl`, `home`, reported only). Rows are pre-selected in SQL (`LIKE '%<script%' OR '%<iframe%'`), then checked in PHP.
- **What counts** (a pure function, tested without WordPress; legitimate embeds and analytics must not match):
  - a `<script>` whose code calls `eval(`, `atob(` or `unescape(`, builds strings with `String.fromCharCode(` with many numbers, writes with `document.write(` from encoded text, or uses obfuscated names like `_0x1a2b`;
  - a `<script src>` that points to a bare IP address;
  - an `<iframe>` hidden with zero or one pixel, `display:none` or `visibility:hidden`.
- Each row with matches is one item: key `post:<ID>` or `option:<name>`, fingerprint the SHA-256 of the matched fragments, label with the title. High.
- **Action «remove the injected code»**:
  - The screen shows the fragments that will go.
  - Draco re-reads the value; if its fragments no longer have the fingerprint of the scan, it refuses («changed since the scan: scan again»).
  - The whole previous value is kept in the quarantine folder (an entry like a file, kind `db`), then **only those fragments** are removed. Options are unserialised, cleaned string by string and serialised again, so widget data is not broken. Caches are cleared.
  - **Put back** writes the previous value again, only if the current value is still the cleaned one. «Download a copy» and «Delete for good» work as for files.
- Changes in `siteurl` or `home` are reported (high), never changed by Draco.

### 3.3 Administrators (kind `admin`)

- **Remove administrator rights**: the account keeps its posts and its login but loses every role, all its sessions are closed and its previous roles are kept in its user meta. Undo: **give the rights back**, the same roles.
- Not offered for your own account, for the last administrator left, or on multisite (super admins are not roles).
- After it, the next scan finds the administrator gone; if someone makes it administrator again, Guardia reports a **reappearance** (the persistence signal of ADR 0001).

### 3.4 Active plugins and scheduled tasks (kinds `plugin`, `cron`)

- Plugin → **deactivate** without running its deactivation code (a malicious plugin's hooks do not run). Undo: **activate again**. Not offered for Draco itself, nor for OPNV WP that carries it.
- Scheduled task with no code behind it → **unschedule**: every event of that hook (time, recurrence, arguments) is kept, then removed. Undo: **schedule again**, the same events.
- Reactivating the plugin or re-adding the task by other means shows as a reappearance.

### 3.5 Sealed record (hash chain)

- Every observation Guardia writes (scans and actions) gets a `seal` column: `SHA-256(previous seal | item | event | severity | count | time | details)`. The last seal is kept in an option.
- Integrity shows «Record intact: N entries, last seal …» or **the first entry that does not match** (edited or deleted rows).
- Anchors outside the table, so rewriting the whole chain is noticed too: the latest seal goes into each action's line in Draco's log and into Guardia's alert e-mails.
- Rows written before this version have no seal and are counted as «before the record was sealed». «Empty Guardia» starts a new chain and logs the last seal of the old one.

### 3.6 A second administrator (optional, off by default)

- Setting in Integrity: **«Ask another administrator before what cannot be undone»**. It can only be switched on when the site has at least two administrators.
- When it is on, **delete for good**, **remove administrator rights** and **switching this setting off** become requests: the other administrators get an e-mail, and one of them (never the one who asked) approves it in Integrity. With Draco's two-step login on, approving also asks for that person's e-mail code. The action runs at approval and is recorded with both names. Requests expire after 24 hours; the one who asked can withdraw it.
- If the site drops to one administrator, the requirement no longer applies and Integrity says so.

### 3.7 Unchanged rules from ADR 0002

- No automatic quarantine, cleaning or deletion. Every action is a POST with a nonce by `manage_options`, behind the per-item lock, logged as `guardia:<action>` with user, time and result.
- Delete for good only from quarantine and after the copy was downloaded; the e-mail code when Draco's two-step login applies.

## 4. Remediation table after this ADR

| Kind | Actions | Undo |
|---|---|---|
| `plugin_file`, modified | replace with the official copy (`replace_plugin`) | put back from quarantine |
| `plugin_file`, not part of the plugin | block, quarantine | lift, put back |
| `db` | remove the injected code (`clean_db`) | put back from quarantine |
| `admin` | remove administrator rights (`revoke_admin`) | give them back (`restore_admin`) |
| `plugin` | deactivate (`deactivate_plugin`) | activate again (`activate_plugin`) |
| `cron` | unschedule (`unschedule`) | schedule again (`reschedule`) |

New remediation values: `revoked`, `deactivated`, `unscheduled` (varchar(12), no schema change).

## 5. Acceptance

1. A modified file of a wordpress.org plugin and an extra PHP file in its folder are reported; a plugin unknown to wordpress.org is «not checked», not suspicious.
2. Replacing a plugin file uses only a copy whose SHA-256 matches; the modified one can be put back.
3. The injection rules match the known patterns and do not match ordinary embeds (YouTube, Google Analytics, a newsletter form): unit tests with both.
4. Cleaning removes only the matched fragments, keeps serialised options valid, refuses when the value changed since the scan, and can be put back.
5. Removing administrator rights is refused for yourself and for the last administrator; giving them back restores the same roles; a re-promotion is a reappearance.
6. Deactivate/activate and unschedule/reschedule round-trip.
7. Editing or deleting one observation row makes the record check point at it.
8. With the second administrator on, the actions above wait for another administrator, expire after a day, and run with both names in the log.
9. Unit tests for the pure parts (rules, table, seals, requests); integration tests in Docker for each action.

## 6. Delivery

1. This ADR and the pure core (allowed actions, injection rules, plugin checksum comparison, seals, requests), with unit tests.
2. Plugin files: scan, replace with the official copy, block and quarantine extras.
3. Database: scan, remove the injected code, put back.
4. Administrators, plugins and scheduled tasks.
5. Sealed record.
6. Second administrator.
7. Release (texts in every language, readme, privacy page) and OPNV WP.

## 7. Implementation notes (0.2.2)

Where the code differs from the text above:

1. Action names fit the observations' 12-character event column: `replace_file` (plugin file), `restore_role`, `deactivate`, `activate`, `unschedule`, `reschedule`.
2. A «modified» fingerprint keeps 48 hex digits of the SHA-256: the fingerprint column holds 64 characters.
3. Database keys are `post-<ID>` and `option-<name>` (no colon), so the downloadable copy opens on Windows too.
4. The checksums answer may give `source` as a list (a release that shares its files with the next one, as hello-dolly 1.7.2): the folder of the installed version is tried first. An answer Draco cannot read is not cached as «not on WordPress.org».
5. «Switched off by Guardia» lists what was switched off with its undo button, so the undo is not lost once the baseline is reviewed. Uninstalling keeps `_draco_revoked_roles`: it is the only record of the roles an account had.
