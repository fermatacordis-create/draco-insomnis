# ADR 0024 — Vigía says whether each change was confirmed, automatic or unconfirmed

- **Status:** ACCEPTED by the owner, 2026-12-21, with the three proposals of point 9 («sí a las tres»). Steps 1 (`Guardia/Changes`) and 2 (`Guardia/Origin`, `Guardia/Origins`) are built, 2026-12-21; steps 3 and 4 are not, and each one needs the owner's go.
- **Scope:** Draco Insomnis for WordPress, standalone and bundled in OPNV WP (the same Draco). What Vigía says about a change it finds. It adds no new block and no new confirmation.
- **Follows:**
  - ADR 0001 and 0004: Vigía's scans, its sealed record and the comparison with WordPress.org.
  - ADR 0017, phase 1: the confirmation before changing code (`Login/StepUp`).
  - ADR 0023 (proposed): critical operations confirmed one by one.

## Principle

> What could not be prevented must be seen, and what was authorised must not look like an attack.

## Context

The confirmation of ADR 0017 stops a stolen dashboard session from changing code. It cannot stop a change that never goes through the dashboard: FTP, the hosting panel, the database, or a flaw in a plugin that lets someone run code. Vigía finds many of those changes afterwards, but it does not know which ones somebody authorised.

What exists today:
- **`StepUp` records the confirmation, not the change.** `stepup:confirmed` keeps who, when and how. It opens a window (10 minutes by default). Which plugins, themes or accounts changed inside that window is not recorded.
- **Vigía records the change, not who authorised it.** Its e-mail says «If you made these changes yourself, there is nothing to do», so the person has to remember.
- **New administrators** are told at once by e-mail, with who did it or that nobody was logged in (`Guardia/AdminAlert`).

Three gaps this ADR also has to deal with:
1. **A plugin's version change makes no event**, and a newly active plugin is only a note, so neither sends an e-mail.
2. **The files of plugins that are not on WordPress.org are not checked** (`PluginCheck`: «not checked», never suspicious). That covers paid and custom plugins, and OPNV itself. A line added to one of them is not seen. Themes in the same case are already watched from the baseline on.
3. **Scans run twice a day.** Only a new PHP file in uploads is looked at sooner, within the hour.

## Decision

### 1. Every change gets an origin

| Origin | When | Shown as |
|---|---|---|
| `confirmed` | A person confirmed it, Draco recorded that operation, and what is on the site is still what that operation left | «Confirmed by Ana, 10:42, passkey» |
| `official` | No confirmation, but every file matches the official WordPress.org copy of that version | «Automatic update, matches the official copy» |
| `declared` | Draco saw an automatic process do it, and there is no official copy to compare with | «Automatic, done by cron: could not be compared» |
| `person` | A logged-in person did it and was not asked (the confirmation is off, or the request came with an application password) | «Done by Ana, not confirmed» |
| `unconfirmed` | None of the above | «**Changed without confirmation**» |
| `before` | It was there before this record began | «From before this record» |

- **The files decide, not only the clock.** A change made during somebody's 10-minute window is not `confirmed` for that reason. It needs its own recorded operation, with the same target and the same result.
- **When in doubt, `unconfirmed`.** A missing record, a digest that does not match or a record whose seal is broken never becomes `confirmed`.
- **`official` applies only to code from WordPress.org** (core, plugins and themes). An unmodified old version with a known flaw also matches, so a **downgrade** is never shown as `official`: it is `unconfirmed` unless somebody confirmed it.

### 2. Each operation is recorded with its result

When an operation that `StepUp` covers finishes, Draco writes one row:
- the kind: install, update, activate, delete, edit, or give a role;
- the target: the plugin or theme folder, the edited file, or the account;
- the version before and after;
- a digest of the result: SHA-256 over the sorted list of code files and their SHA-256, or the account's role;
- who, when, and the confirmation it belongs to (passkey, login app or e-mail code);
- how it ran: dashboard, REST, cron or WP-CLI.

Notes for the build:
- It is written **after** the operation, from WordPress's own hooks (`upgrader_process_complete`, `activated_plugin`, `deleted_plugin`, `switch_theme`, `set_user_role`…). A failed operation leaves no «confirmed» row.
- Ten plugins updated in one go are ten rows under one confirmation.
- Automatic updates, cron and WP-CLI are recorded too, **without being asked or stopped**, as ADR 0017 decided.
- If the digest cannot be finished in time, the row stays `pending` and the next scan step completes it. Until then the change is shown as «being checked», not as confirmed.

### 3. Where it is kept

- In a table of its own, chained with SHA-256 like Vigía's record (ADR 0004). Vigía's sealed fields are not changed, so existing chains stay valid.
- The last seal of this record goes in Vigía's e-mail, next to the one that already goes.
- Rows are kept while the item is on the site, and for a year after. Draco's general log keeps only 90 days, which is too short to answer «who installed this?».
- It keeps names, versions, digests and the user name. Never file contents.

### 4. Origin and severity are two different things

- **`confirmed` never lowers a severity.** Someone can confirm, in good faith, a plugin that carries malicious code. Dangerous code stays high.
- **`unconfirmed` raises to at least medium** a new plugin, an unexplained version change and a downgrade, which today are a note or nothing. Medium is what the e-mail needs to include them.
- Vigía's automatic block keeps its own rules (ADR 0002). Origin alone never blocks, moves or deletes anything.

### 5. Plugins that are not on WordPress.org are watched from the baseline

As themes already are (ADR 0011):
- their code files are fingerprinted at the first scan that includes them, and that scan is their baseline, not news;
- a later change without a recorded operation is `unconfirmed`;
- a recorded update makes the new files the new baseline, unless they hold dangerous calls.

Without this, the label would be silent exactly where there is no official copy to compare with.

### 6. A look right after a change

- A minute after a recorded operation, Vigía looks at **that target only**, not at the whole site.
- It confirms that what is on the disk is what the operation left.
- The two daily scans stay, and they are still what finds a change made by FTP or by an exploit: that can take up to 12 hours, or longer if the site has no visits and WP-Cron depends on them.

### 7. What the person sees

- **The e-mail** has `unconfirmed` first, then `person` and `declared`. `confirmed` and `official` are one summary line, and never cause an e-mail by themselves.
- **Vigía's screen** shows the origin on each finding and can filter «Without confirmation».
- **«It was me»** on an unconfirmed change asks for the same confirmation as `StepUp` (passkey first) and records who accepted it and when. The history keeps that it was unconfirmed at first. A stolen session cannot use it to hide its own work.
- Several changes accepted together need one confirmation, after showing the list.
- With the code confirmation switched off, the screen says so instead of presenting everybody's work as suspicious.

### 8. What it does not promise

- **It detects; it does not prevent.**
- **Someone who controls the server can lie to it.** They can switch Draco off, edit its tables or run code as WordPress. The chain shows edited rows only when compared with a seal kept elsewhere, which today is the e-mail. A copy of the record outside the site is a separate step (see «Not in this ADR»).
- **`unconfirmed` is not «attack».** The owner's own FTP upload looks the same. The text must say «check it», never «you have been hacked».
- **Ordinary content is outside:** texts, menus and the settings of other plugins. Vigía keeps looking there only for injected code.

### 9. Owner's decisions (2026-12-21)

1. **The owner's own FTP and WP-CLI work.** FTP is `unconfirmed`, because nothing tells it apart from an intruder's; WP-CLI is `declared` and always listed. In both cases «It was me» closes it.
2. **OPNV, SOLΞ and Kuxu updating by themselves.** They are `declared` with their name, and there is no warning when the files match the digest of the signed package they installed. A name alone proves nothing, because any plugin can claim to be OPNV. Without that digest it stays `declared` and is listed in the e-mail. This needs a change in OPNV, as a separate work order.
3. **Point 5 is for every site, not an option.** It is on for everyone, with a limit on files per plugin, and a visible notice when a plugin goes over it. The cost has to be measured first on a large site on shared hosting.

## OPNV Civil Code (CC-001, Libro XIII)

- **Art. 96 (least intervention):** it only observes and labels.
- **Art. 97 and 99:** each change keeps who authorised it, what and when.
- **Art. 109 (both risks).** *Of acting:* false alarms that teach people to ignore the e-mail; that is why matching files count as normal and the wording is neutral. *Of not acting:* a change nobody authorised stays mixed with the ordinary ones.

## Build order (each step needs the owner's go)

1. Record each operation with its result (points 2 and 3). Nothing new is shown yet. **Built.** The two parts of point 3 it left out, the last seal in the e-mail and the old rows, came with step 2.
2. Origins in the screen and the e-mail, with «It was me» (points 1, 4 and 7). **Built;** see «How step 2 reads the points above».
3. Plugins not on WordPress.org (point 5), after measuring the cost.
4. The look right after a change (point 6).

Step 2 without step 3 must say on screen which plugins are not checked, as today.

## How step 2 reads the points above

- **A new plugin is never `official`.** Copying an official plugin by FTP and switching it on in the database is what an intruder does with a file manager. `official` is for a new version of something already there.
- **A plugin that starts running needs its own activation** in the record. Its files being known is not enough.
- **One file needs the operation that put it there.** A later operation on another file of the same plugin does not cover it: that would hide a file touched by FTP in between. When in doubt, `unconfirmed`.
- **An automatic update that leaves a file that is not the official one:** the file is `unconfirmed`.
- **The version of WordPress and of each theme** is watched like a plugin's (new kind `version`).
- **`person` and `declared` can cause an e-mail** when they bring a plugin, a theme or a version, whatever their level. Dangerous code is always told, also when it was confirmed.
- **`confirmed` is checked again each time it is shown:** if its row, or the one before it, was edited or deleted, it is `unconfirmed`.
- **«It was me» always asks,** also inside the 10 minutes: they belong to the session, and a stolen session must not answer for its own work.
- **The origin is one more sealed entry about the finding.** Neither the finding nor the sealed fields change.
- **Old rows are emptied, not deleted,** and a sealed row says which: the chain can still be checked.
- **Not on this list:** texts, scheduled tasks, pages and what the web shows have no origin.

## Acceptance tests (in a throwaway WordPress)

1. A plugin updated from the dashboard with a passkey is `confirmed`, with the person, the time and the method.
2. One file of that plugin edited by FTP afterwards is `unconfirmed`, even inside the same 10 minutes.
3. While one administrator's window is open, a plugin copied to the folder by FTP and activated in the database is `unconfirmed`.
4. An automatic update of a WordPress.org plugin is `official` and sends no e-mail. The same update with one altered file is `unconfirmed`.
5. A downgrade by FTP to an official old version is `unconfirmed`.
6. An update that fails half-way leaves no `confirmed` row.
7. A paid plugin (not on WordPress.org) with one line added by FTP is found by the next scan as `unconfirmed`.
8. A confirmed plugin that holds dangerous code keeps its high severity.
9. «It was me» with only a stolen session cookie is refused; with the passkey it is accepted, and the history keeps both facts.
10. Deleting or editing a row of the record breaks the chain, and the changes that depended on it become `unconfirmed`.
11. On a site with a baseline from before, the first scan marks everything `before` and sends no e-mail about it.
12. Updating ten plugins at once on shared hosting does not time out: the pending digests finish in later steps.
13. Cron, automatic updates and WP-CLI are never asked for a confirmation or stopped.

## Consequences

- The e-mail answers the question it leaves open today: was this authorised, and by whom?
- One more table, and more file reading for plugins that are not on WordPress.org.
- People who work by FTP will see their own changes until they accept them.
- No new outside service. The comparison uses the WordPress.org checksums that Vigía already asks for.

## Not in this ADR

- Code. This is only the decision.
- Phase 2 of ADR 0017 (a second administrator before the change) and ADR 0023: they act before the change; this one, after. When ADR 0023 is built, its confirmations are recorded here in the same way.
- A copy of the record outside the site, for example in OPNV. It needs its own decision on what is sent, where and for how long.
- The other editions of Draco.
