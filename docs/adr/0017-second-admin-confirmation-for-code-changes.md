# ADR 0017 — Second-admin confirmation (with passkey) for code changes

- **Status:** ACCEPTED by the owner, 2026-12-12 (all three proposals). Not implemented yet. Written at the owner's request as a work order for the Draco agent (see *Owner's decisions*). Numbered after 0016 (Vigía) on `main`.
- **Status update:** 2026-12-20. Brought to `main` as written, with a status note at the end (*Status as of 2026-12-20*). The decisions above are unchanged.
- **Scope:** the WordPress plugin. A step-up confirmation before a human applies a **code change** or creates a **privileged account**, so that a stolen or live admin session cannot change code on its own. Does **not** touch automated flows (cron, WP auto-update, SOLΞ/Kuxu), and does not replace the account lock or cosign — it sits on top of them.

## Context

Draco protects **logging in** well: CoSign (a second administrator co-signs), MFA (an e-mail code), and AccountLock (only owner-approved privileged accounts can act, checked on every request via `determine_current_user`, not only at the login form). Verified in the lab: of three admins, only the owner-approved one acted; the others were refused.

The gap is **after** login. Once an administrator has a session — their own, or **stolen** — they can install, upload or edit a plugin or theme, i.e. run code, with **no second confirmation**. Guardia only **detects** it afterwards (`Guardia/AdminAlert` fires on `set_user_role`; the scanner flags new/changed files on the next pass). The owner's point: *an administrator working on the site does not stop attacks* — a stolen session attacks while the real admin works.

What already exists and should be reused:
- **Draco:** `Login/Passkeys`, `Login/PasskeyLogin`, `Login/PasskeyScreen` (WebAuthn is already wired for login); `Login/AccountLock` (`onUserChange`, `approve`, `refused`, the watched-settings freeze); `Login/CoSign` (cross-admin approval pattern, direct and by e-mail); `Login/BackupCodes` (recovery); `Guardia/AdminAlert`, `Guardia/Approval`, `Guardia/Lock`.
- **OPNV (the *rule* can live here):** the dual-validation idea already exists in OPNV internals — `Core/Policy/PolicyEngine` (`require_approval` by risk), `Governance/.../PilotDeploymentRunner` (`two_man`, quorum 2), `Shared/Messaging/.../SolxService` (`four_eyes` / human-in-the-loop), and the `Core/Constitution` rules engine. None of these is wired to WordPress admin code-change actions today. Draco **enforces**; the policy may be **expressed** in the Constitution.

A passkey step-up is stronger than a password cosign for this: a stolen cookie cannot produce a WebAuthn assertion, so it resists session theft and phishing.

## Decision

A sensitive, human-initiated action is **held pending** and only applied after it is **confirmed**. Confirmation is a **passkey** step-up, and for the strongest actions a **second, different administrator** confirms (maker-checker).

### The rule (four parts)

1. **Code changes are held.** Installing, uploading or updating plugins/themes, and editing plugin/theme files, are **not applied immediately**: they are queued as a pending change.
2. **A second administrator (not the requester) confirms, with a passkey.** Without that confirmation the change is not applied. The cookie alone never suffices.
3. **Privileged-account creation with no acting admin session is held.** Creating or promoting a user to a privileged role (admin, editor, shop manager) when **no owner-approved administrator is acting** (WP-CLI, exploit, direct DB) is queued pending confirmation — not applied silently. (Today `AccountLock::onUserChange` leaves it *unapproved*; this hardens it to *held + confirm*.)
4. **Automated flows are exempt** (next section), or the fleet breaks.

### Gated actions

**Gated (need confirmation):**
- `install-plugin`, `upload-plugin`, `upload-theme`, manual plugin/theme update from the dashboard.
- File editors: `plugin-editor.php`, `theme-editor.php` (`edit_plugins`, `edit_themes`).
- Create / promote a user to a privileged role.
- File uploads: **only** code-like extensions (`.php`, `.phtml`, `.phar`, `.zip`, `.js`, …). Ordinary images are out by default, with a switch to gate all uploads.

**Exempt (critical — never gate):**
- WordPress auto-updates (`wp_maybe_auto_update`) and cron events.
- Server-side updates by **SOLΞ phase 4** (`SolePluginUpdates`, "update plugins with a copy") and **Kuxu**: no human is present.
- Legitimate server provisioning (OPNV `owner-ensure`, the owner's own WP-CLI): allowed via an **explicit exception** — a `wp-config.php` define (e.g. `DRACO_PROVISION_OK`) or a one-time ticket. Without it, held.
- WooCommerce `customer` sign-ups and any non-privileged role: never gated.

**Design key:** tell a *human dashboard action* from an *automated/CLI process*. The gate hooks the admin UI action, **not** the underlying function, or it would break SOLΞ/Kuxu/auto-updates. Use context signals (`doing_action('wp_maybe_auto_update')`, `wp_doing_cron()`, `defined('WP_CLI')`, REST/XML-RPC, an acting logged-in user) to classify.

### Comfort

- Passkey **once**, then a short **grace window** (configurable, 5–15 min) like `sudo`: within it the same admin keeps working without re-prompting. The **second-admin confirmation** is still per change (or per batch from one session).

### No passkey / recovery

- Anyone who can edit code should have a passkey enrolled. If not: a weaker second step (e-mail code) or deny — configurable.
- **Backup codes** (already in Draco) so a lost device does not lock the owner out.
- An emergency `wp-config.php` define to lift the gate (as `DRACO_LOCK_OFF` does for the account lock).

## To verify / fix alongside

A lab test in vox (account lock + cosign + MFA on) left **one point open**: a minted-cookie session for an **unapproved** admin (`zz-backdoor`) reached a Draco screen (`users.php?page=draco-recovery-email`) instead of being turned away entirely, even though `AccountLock::refused()` reported it as refused. Confirm in a throwaway WordPress whether a **stolen session of an unapproved account** is neutralised at `determine_current_user`, or whether the forced recovery-email screen lets it through too early — and fix if so.

## Acceptance tests (in a throwaway WordPress, not vox)

1. An approved admin tries to install/edit a plugin → **held**, not applied; the other admins are notified.
2. A **second** admin confirms with a passkey → applied. With only the cookie/stolen session → **not** applied.
3. Creating an admin by WP-CLI without the provisioning mark → **held**, cannot act. With the mark → applied.
4. A SOLΞ phase-4 update, a WP auto-update and a cron run → **applied with no passkey prompt**.
5. Uploading an ordinary image → no friction; uploading a `.zip`/`.php` → confirmation required.

## Owner's decisions (2026-12-12)

The owner accepted the three proposals:

- **Grace window:** 10 min by default (configurable, 5–15 min).
- **No passkey:** allow the change with an e-mail code; a setting can switch it to *deny*.
- **Watched settings** (site e-mail, address, default role, open registration): not gated; they stay with the current `AccountLock` freeze.

## Consequences

- Closes the main remaining gap: code changes and privileged-account creation need a second, phishing-resistant confirmation; a stolen session alone cannot change code.
- Cost: more friction for real admins (mitigated by the grace window and by gating only code-like actions), a lockout risk (mitigated by backup codes and the emergency define), and care to exempt every automated path so the fleet's own updates keep working.

## Status as of 2026-12-20

*Added when this ADR was brought to `main`. It records what is built and how this ADR relates to ADR 0022 and ADR 0023. It does not change the decisions above.*

**Built: phase 1, the person's own confirmation (`Login/StepUp`).** Before a person does any of these from the dashboard, they confirm it is them:
- installs, uploads, updates, activates, edits or deletes a plugin or theme;
- gives someone the administrator, editor or shop-manager rights.

They confirm with a passkey or the login app. Someone with neither gets an e-mail code, or a refusal when the site chose «not allowed» (owner's decision 2). Then the same person, in the same session, is not asked again for 10 minutes, 5 to 15 configurable (owner's decision 1). Not asked: WordPress's automatic updates, cron, WP-CLI, and SOLΞ/Kuxu acting on the server. Emergency exit: `define('DRACO_STEPUP_OFF', true);` in `wp-config.php`.

**Not built: phase 2, the rule of this ADR proper.** These are still decided and not built:
- a code change held until a **second, different administrator** confirms it with a passkey (maker-checker);
- privileged accounts created with no administrator acting (WP-CLI, an exploit, the database) held until confirmed, and the provisioning exception;
- the confirmation of uploads with code-like extensions.

Each needs the owner's go.

**How it fits with ADR 0022 and ADR 0023:**
- **ADR 0022** (the hierarchy of ways in) keeps this ADR's place: after login, confirmations follow the same order (passkey, then the login app, then an e-mail code where this ADR allows it).
- **ADR 0023** (critical operations) is stricter for **administrators only**:
  - giving the administrator role, taking it away, or changing another administrator's password or e-mail is a critical operation there;
  - it is confirmed for that one operation, and **never with an e-mail code**.

  So the e-mail code this ADR allows (owner's decision 2) still covers editor and shop-manager rights and code changes, but **not** making someone an administrator. Once ADR 0023 is built, its rule wins for that case.
- **The 10-minute window** of this ADR is kept for ordinary administration; ADR 0023 says it never covers a critical operation.
- **Phase 2's second administrator** stays as this ADR decides it. ADR 0023's optional co-signature of critical operations does not replace it.

**The point under «To verify / fix alongside» is still open.**
- What the code does: the account lock turns an unapproved privileged account into nobody at the moment WordPress decides who the user is (`AccountLock::currentUser` on `determine_current_user`). An integration test covers that at the filter level (`tests/integration/AccountLockTest.php`).
- What is still missing: nobody has repeated in a browser the case that was observed, a minted-cookie session of an unapproved administrator reaching `users.php?page=draco-recovery-email`. Until that is done in a throwaway WordPress, this point is not closed.
