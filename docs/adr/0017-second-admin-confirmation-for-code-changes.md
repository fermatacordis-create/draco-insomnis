# ADR 0017 — Second-admin confirmation (with passkey) for code changes

- **Status:** DRAFT / proposed, 2026-12-11. Written at the owner's request as a work order for the Draco agent; not yet accepted, not implemented. Three decisions are still the owner's (see *Open questions*). Numbered after 0016 (Vigía) on `main`.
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

## Open questions (owner's call; proposals in brackets)

- Default grace window? [10 min]
- With no passkey: deny, or allow with an e-mail code? [e-mail code, configurable]
- Also gate the sensitive settings already watched by `AccountLock` (site e-mail, address, default role, open registration), or leave those to the current freeze? [leave to the freeze]

## Consequences

- Closes the main remaining gap: code changes and privileged-account creation need a second, phishing-resistant confirmation; a stolen session alone cannot change code.
- Cost: more friction for real admins (mitigated by the grace window and by gating only code-like actions), a lockout risk (mitigated by backup codes and the emergency define), and care to exempt every automated path so the fleet's own updates keep working.
