# ADR 0023 — Critical operations confirmed one by one; maintenance mode that never lowers who can get in

- **Status:** proposed, 2026-12-20. The owner gave the go for this text only: documentation in the lab, in its own pull request. Nothing here is built, and each build step needs the owner's go.
- **Scope:** Draco Insomnis for WordPress, standalone and bundled in OPNV WP (the same Draco). What happens **after** login: which actions ask for a confirmation, how strong it is, and how to work on the site without Draco getting in the way. It does not cover OPNV's own ADRs or the Mini PC.
- **Follows:**
  - ADR 0004: Guardia's «ask another administrator before what cannot be undone».
  - ADR 0017: confirmation before changing code. Accepted 2026-12-12; its text is on the branch `docs/code-change-and-mail-tasks`, not yet on `main`. Phase 1 is built as `Login/StepUp`.
  - ADR 0019: strict mode.
  - ADR 0022: the hierarchy of ways in.

## Principle

> Security in proportion to the risk of the operation, not to the number of mechanisms available.

Editing a page needs nothing more. Updating a plugin needs a quick confirmation. Switching Draco off, or changing who is an administrator, needs a confirmation for that one operation, and a second person when the site asks for it.

## Context

What exists today:
- **Code-change confirmation (ADR 0017 phase 1, `Login/StepUp`).** Before someone installs, uploads, updates, activates, edits or deletes a plugin or theme, or gives someone a privileged role, they confirm who they are:
  - with their passkey;
  - with the login app;
  - or, with neither, with an e-mail code (the owner's choice; a setting turns it into «not allowed»).

  After that, the same person in the same session is not asked again for 10 minutes (5 to 15, configurable). Automatic updates, cron, WP-CLI and SOLΞ/Kuxu are not asked.
- **Guardia's approval by another administrator (ADR 0004)**, off by default, for what cannot be undone. A request is approved by an administrator who did not ask for it and expires after a day.
- **Strict mode (ADR 0019).** Draco's settings and switching Draco off need an unlock file on the server.
- **Each protection has its own switch**, and most have a «log only» mode. Several already never stop administrators: the firewall does not inspect people who can edit the site, and the pace limit and the country filter skip administrators.

What the owner asked for on 2026-12-20:
- keep the 10-minute window for ordinary administration;
- confirm critical actions one operation at a time;
- add a maintenance mode, so that nobody switches protections off for good just to work.

## Decision

### 1. Three levels

| Level | Examples | Confirmation |
|---|---|---|
| Ordinary work | Edit and publish content, manage media, moderate comments | None beyond the login. |
| Administration | Install, update, activate or delete plugins and themes; edit their files; give a privileged role other than administrator | As today (ADR 0017 phase 1). Passkey, login app or, if the site allows it, an e-mail code. Then a 10-minute window (5 to 15) for that person in that session. |
| Critical operations | The closed list in point 2 | One confirmation per operation (point 3), and a second administrator when the site's policy asks for it (point 4). |

### 2. Critical operations (closed list)

Adding an operation to this list needs a change to this ADR.

1. **Draco itself:** deactivating, deleting or replacing Draco, or the plugin that bundles it.
2. **Administrators:**
   - creating one, or giving someone the administrator role;
   - taking the role away from another administrator;
   - changing another administrator's password or e-mail;
   - deleting an administrator.
3. **Draco's security policies**, when they are switched off or weakened:
   - the login second step;
   - the co-signature;
   - the code-change confirmation;
   - the account lock;
   - strict mode;
   - «this account confirms only with its passkey»;
   - the trusted-device setting;
   - the firewall going from «block» to «log only» or off;
   - the recovery file.

   Making a policy *stronger* is not a critical operation.
4. **Starting maintenance mode** (point 5).

### 3. Confirmation of one operation

- **Bound to one operation.** The confirmation covers all of this, and nothing else:
  - the person and their session;
  - the kind of operation;
  - its target (the user, the plugin, the setting);
  - a digest of the new values.
- **Single use and short.** It lasts 5 minutes and is spent when the operation runs. A different target or a different value needs a new confirmation.
- **Separate from the 10-minute window.** A critical confirmation does not open the window. The window never confirms a critical operation. One critical confirmation never authorises a second one.
- **How:**
  - with a passkey with user verification;
  - if the account has no passkey, with a login-app code (or a backup code);
  - **never with an e-mail code**, because whoever controls the mailbox can reset the password.

  An administrator with neither cannot run critical operations from the dashboard until they add a passkey or the login app to their own account. That limits what they can do; it does not lock them out of the site. The `wp-config.php` exits stay for an emergency (they need the server).
- **With strict mode on,** the unlock file is still needed, as today, and the confirmation as well. Neither replaces the other.
- **Outside, as in ADR 0017:** WordPress's automatic updates, cron, WP-CLI, and SOLΞ/Kuxu acting on the server. What they change is recorded.
- **Recorded:** `confirm:critical`, with who, what, the target, the method used and the result. A refused or expired confirmation is recorded too.

### 4. Co-signature of a critical operation (optional)

- **Off by default.** The site can ask for a second administrator for all or part of the list in point 2.
- **Reuses Guardia's approval (ADR 0004)** instead of building another one:
  - the operation waits;
  - another administrator approves it with their own confirmation (point 3);
  - it runs at that moment, recorded with both names;
  - it expires if nobody approves it in time.
- **The requester never approves their own request.**
- **Only an eligible administrator approves.** Eligible here means the same as for the login co-signature (ADR 0022, PR #245): a passkey or the login app added at least a day ago, and not only the app with a password changed today.
- **Nobody is locked out.** When there is no eligible administrator to approve, the operation needs only the requester's own confirmation. The log says why, and every other administrator is told.

### 5. Maintenance mode

Its purpose is to work on the site without Draco's protections that act on everyone, or act by themselves, getting in the way. **It never lowers who can get in, nor how.**

- **Starting it:**
  - only with a passkey with user verification;
  - no login-app code and no e-mail code;
  - it is a critical operation (points 2 and 3), so it is confirmed for that one start.

  An administrator without a passkey is not offered it. The individual switches stay as today.
- **Length:** 15, 30 or 60 minutes. **60 at most.**
  - It cannot be extended.
  - Another period needs a new passkey confirmation after this one ends.
  - Each start is recorded separately.
- **Ending it:**
  - **Automatically, when the time is up.** The end time is stored and every paused protection reads it on each request, so the end does not depend on cron.
  - Any administrator can end it earlier with «Resume now», without confirming: resuming is always safe.
- **Recorded and told:**
  - `maintenance:start` keeps who, which protections, the length and the end time;
  - `maintenance:end` keeps how it ended (time up, or early, and by whom);
  - an e-mail goes to every other administrator at the start and at the end, through the site's own e-mail (no outside service);
  - a notice in the dashboard shows every administrator the time left and «Resume now».
- **With strict mode on,** starting maintenance also needs the unlock file, like any change to Draco.
- **What «paused» means.** A paused protection lets the request through and **records what it would have stopped** (its «log only» behaviour). It is never switched off, and its settings are not changed. When maintenance ends, nothing has to be restored: each protection reads the end time and goes back to its own mode. Where a protection has no log-only behaviour yet, the build adds it; a protection that cannot have one is not on the list.

#### 5a. Protections that maintenance may pause (fixed list)

Only these, all at once. There is no pausing of protections one by one: each protection already has its own switch in the settings.

| Protection | Why it can get in the way of maintenance | During the pause |
|---|---|---|
| Firewall, for visitors (and early protection) | Testing forms and pages as a visitor, payment or webhook tests, a migration tool calling the site | Records what it would stop; lets it through. |
| Country filter | Testing from a VPN or a tool abroad | Records; lets it through. |
| Anti-copy: pace limit and fake crawlers | Your own crawler, cache warmer or SEO audit | Records; lets it through. |
| Plugin shield | Testing, as a visitor, the forms of a plugin with a known flaw, while updating it | Records; lets it through. |
| Upload check with ClamAV («block» mode) | A plugin or theme package wrongly flagged | Records the finding; lets the upload through. |
| Guardia's automatic actions | Updates change many files at once | Scans keep running and recording; nothing is blocked or quarantined by itself. What changed during maintenance is marked «during maintenance» and listed for review after it. |

#### 5b. Controls that maintenance never pauses

Nothing in maintenance mode can touch these:

| Control | Why |
|---|---|
| Login: password checks, passkeys and the trusted-device rules | Maintenance never changes who can get in. |
| The second step (login MFA) | The same. |
| The login co-signature and its limits | The same. |
| The code-change confirmation (ADR 0017) | Maintenance is when most code changes; it must stay confirmed. |
| Critical-operation confirmations and their co-signature (points 3 and 4) | Otherwise the pause would be a way around them. |
| The account lock | An unapproved administrator never acts. |
| Strict mode | Only its unlock file opens it. |
| Failed-login limits and the block list at the login and XML-RPC | Attacks on the login do not stop during maintenance. |
| Session protection: the recovery-file confinement and session ends | A pause must never turn a limited session into a full one. |
| Draco's log and Guardia's sealed record | Everything done during the pause must stay traceable. |
| Rules already written to the server: the `.htaccess` sections in uploads and Guardia's blocks | Maintenance never rewrites server files; removing them would open what they close. |
| The protection against deactivating Draco | Switching Draco off is a critical operation of its own. |
| The `wp-config.php` emergency exits | They stay as they are, and they need the server. |

### 6. OPNV Civil Code (CC-001, Libro XIII)

- **Art. 96 (least intervention).** «Observe before intervening»: a paused protection keeps recording instead of being switched off. Only what gets in the way is paused, not all of Draco.
- **Art. 97 and 99.** Every start, end and critical confirmation records who authorised it, what and when, so the chain can be rebuilt.
- **Art. 107.** Every automation must be pausable, revocable and auditable. Guardia's automatic actions are paused that way, and the scans keep their record.
- **Art. 109 (risk of action and of inaction), for maintenance mode:**
  - *Risk of action:* for up to an hour, attacks on visitor-facing parts are recorded instead of stopped. A stolen session alone cannot start the pause (it needs the passkey). The other administrators are told, and anyone can end it.
  - *Risk of inaction:* without a bounded pause, people switch protections off to work and forget them. That is the failure ADR 0022's principle names.
- **Art. 110:** classified, evidenced, authorised, traceable, auditable and reversible. The pause ends by itself.
- **Classification (Art. 100):**
  - Starting maintenance is a temporary, delegated, bounded and reversible change of the defence posture. It is proposed as the S2 regime (Art. 102), with both risks recorded (Art. 109). It does not reduce the site's availability, so it is not S3.
  - Publishing the built feature to the live sites is a separate decision: S3, two of two (Art. 103).

## Acceptance tests (for when it is built, in a throwaway WordPress)

1. A plugin update inside the 10-minute window needs no new confirmation. Deactivating Draco, inside that same window, asks for a confirmation of that operation.
2. One critical confirmation (deactivating Draco) does not authorise another one (making a user an administrator). The same operation with another target asks again. After 5 minutes, it asks again.
3. An administrator without a passkey confirms a critical operation with the login app. An e-mail code is never offered for it. An administrator with neither cannot run it, and can still log in and work.
4. With critical co-signature on:
   - the requester cannot approve their own request;
   - a co-signer whose factor was added today cannot approve;
   - with no eligible co-signer, the requester's own confirmation is enough, recorded and told.
5. Maintenance cannot start without a passkey. It ends by itself at 60 minutes without cron, and «Resume now» ends it at once.
6. During maintenance:
   - a firewall-blocked request from a visitor goes through and is recorded;
   - logging in still needs the second step;
   - a plugin update still asks for confirmation;
   - an unapproved administrator is still refused;
   - five failed logins still block;
   - the uploads `.htaccess` is untouched.
7. The other administrators receive the start and end e-mails. The log has `maintenance:start` and `maintenance:end`.
8. With strict mode on, maintenance does not start without the unlock file.

## Consequences

- One more confirmation for the few critical operations, even inside the 10-minute window. Ordinary administration does not change.
- Administrators without a passkey or the login app can no longer run critical operations from the dashboard until they add one. The screen says so; it is not a lockout.
- A bounded, recorded pause replaces the habit of switching protections off to work.
- No new outside service. E-mails use the site's own e-mail.
- The default does not change: critical co-signature is off, and maintenance mode is never on by itself.

## Not in this ADR

- Code. This ADR is only the decision; each build step needs the owner's go.
- Phase 2 of ADR 0017 (a second administrator for every code change) stays as ADR 0017 says.
- Any change to the live sites.
