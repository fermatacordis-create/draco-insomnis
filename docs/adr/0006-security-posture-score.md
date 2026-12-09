# ADR 0006 — Security posture score (SPS)

> Editorial note: this module was approved under the name «Guardia». Since ADR 0016 its current name is «Vigía».

- **Status:** implemented in 0.2.4, 2026-11-30 (#148 core, #149 card, «This is expected» and calibration, translations in the release); accepted by the owner the same day
- **Scope:** Draco Insomnis for WordPress (standalone and bundled in OPNV WP)
- **Inputs:** two proposals from another assistant (a score with plus and minus points by area; then «ADR-0003 SPS», subtraction only, with exact weights), and the corrections agreed on 2026-11-29: subtraction only, the grade never alone, an open critical finding limits the grade to D, the weights checked on the owner's real sites before publishing.

## 1. Context

Draco now knows many separate things about a site: whether administrators log in with a second step, what Guardia found and what is still open, what the site shows to the web (ADR 0005), whether PHP still gets security updates, whether WordPress is up to date, which installed plugins have known vulnerabilities. Each lives on its own screen. An owner who is not a security person needs one answer first — how exposed is this site today, and what should I do first — and then the list.

## 2. Decision

### 2.1 A layer over what Draco already knows

The score is **computed from data Draco already has**, on the server, when a screen shows it: no new scanner, no request to anyone. A new capability of Draco changes the score only by adding a fact here. The pure part (`Guardia\Posture`, no WordPress) takes the facts and returns the score, the grade and the causes; it is tested on its own.

### 2.2 Only subtraction

The score starts at 100 and every problem takes points away; nothing adds points (the first proposal gave points for «blocked elements», which rewards having had a problem). It never goes below 0. Each area has a ceiling, so one kind of problem cannot hide all the others.

| Area | Fact | Points | Ceiling |
|---|---|---|---|
| Identity | Draco's two-step login does not apply to administrators | −15 | |
| | an administrator who uses the login app has no backup codes left | −5 | |
| | an administrator Guardia reported as new and nobody handled | −10 each | −20 |
| Findings (Guardia, open) | critical | −12 each | −36 |
| | high | −5 each | −20 |
| | medium | −2 each | −10 |
| Exposure (ADR 0005, open) | `.env` readable | −25 | |
| | `.git` readable | −25 | |
| | a copy can be downloaded | −20 | |
| | a folder lists its files | −10 | |
| | user names can be listed | −10 | |
| | versions shown | −5 | |
| Updates | PHP without security updates (php.net) | −20 | |
| | a WordPress update is waiting | −15 | |
| | installed plugin or theme with a critical known vulnerability (only when that check is on) | −15 each | −45 |
| Transport | the site's address is not HTTPS | −10 | |

- **Open** means: still there (not missing), not blocked, quarantined, fixed or switched off, and not accepted (2.4). Baseline items the owner already reviewed are not findings; a new administrator counts in Identity and an exposure in Exposure, never twice.
- Dropped from the proposals: points for «single administrator» (Draco's second-administrator features need two), for passkeys (Draco has none yet), and «PHP runs in uploads» (EXP-005 is not done; every PHP file in uploads is already a Guardia finding).

### 2.3 Grade, and the cap

| Score | Grade | Risk |
|---|---|---|
| 95–100 | A+ | low |
| 90–94 | A | low |
| 80–89 | B | medium |
| 65–79 | C | medium |
| 50–64 | D | high |
| 0–49 | F | critical |

- **An open critical problem limits the grade to D** (the score shown is at most 64), whatever the sum: a critical Guardia finding, a readable `.env` or `.git`, a downloadable copy, or a critical known vulnerability. A site with one of those must never look like an «A».
- **The grade never goes alone**: it is always shown with the list of causes, each with its points and a link to where it is fixed (the «Fix» buttons of ADR 0005 included).
- What Draco **could not check** is listed as «not checked», never counted as fine or as bad: Guardia without a baseline, the known-vulnerability check switched off, wordpress.org unreachable.

### 2.4 «Expected» — so the score can be honest

A finding the owner knows is legitimate (a file their hosting adds, an administrator they made) would otherwise lower the score for ever. Each open Guardia finding gets **«This is expected»** (remediation `accepted`, undo «No longer expected»): it stops counting, stays in the history, and if the item changes again (new fingerprint) or comes back, it is a finding again. Exposures (`.env`, `.git`, copies…) cannot be accepted: they have «Fix».

### 2.5 Where it is shown

- At the top of **Overview**: the score, the grade, the risk word, the causes with their points and links, and the last scores (kept after each Guardia scan, the last 12), so the owner sees the trend.
- The same card in **Integrity**, above the findings.
- Nothing leaves the site. OPNV's panel may read it later through its own channel (not in this ADR).

### 2.6 The weights are checked before publishing

Before the release, the score is computed **read-only** on the owner's real sites (the ten WordPress sites on the hosting, through WP-CLI, nothing written). If a weight gives a result that does not match what an expert would say about a site, it is changed here, with the reason.

## 3. Acceptance

1. Unit tests: each fact takes its points; ceilings hold; the score never goes below 0; an open critical problem caps the grade at D; «not checked» is listed and does not change the score; a site with nothing wrong scores 100 (A+).
2. «This is expected» removes a finding from the score and a change of the item brings it back.
3. Overview and Integrity show the score with its causes; checked in a browser.
4. Read-only run on the owner's sites, results in the implementation notes.

## 4. Delivery

1. This ADR and the pure core (`Posture`), with the `accepted` remediation.
2. Facts from WordPress, the card in Overview and Integrity, «This is expected», score history.
3. Read-only run on the real sites; weights adjusted if needed.
4. Release (texts in every language, readme, privacy page) and OPNV WP.

## 5. Implementation notes (0.2.4) — the run on the owner's sites

Read-only on the owner's ten WordPress sites (exposure estimated from the disk and the settings, since most ran Draco before 0.2.3 and asking them for `.env` or `.git` would have been logged as attacks):

1. **Copies split.** Nine sites had copies in the public folder. A real check on the site already running 0.2.3 found three `wp-config.php` copies served with the database password (moved out, the password and the keys changed the same day); another site served a 160 MB debug log and two a plugin ZIP; on the rest the same names answered 403. A copy of `wp-config.php` or of the database now takes 20 points and caps the grade at D (`Posture::SECRET_COPY`, `Exposure::secretCopy()`); any other copy or archive takes 10, without the cap.
2. **No grade without a baseline.** One site with no Guardia baseline came out «A+» with almost nothing checked. The card now shows the points with «Incomplete» and a link to take the baseline.
3. **«This is expected» in use.** Five sites had the hosting's `default.php` in the root as a high finding: a legitimate file that an owner marks as expected once.
4. The other weights matched what an expert would say: the site without two-step login for administrators came out B (85).
