# ADR 0003 — Two-step login: authenticator app (TOTP) and backup codes

- **Status:** implemented in 0.2.1, 2026-11-29 (#133 core, #134 screen, #135 login, translations in the release)
- **Scope:** Draco Insomnis for WordPress (standalone and bundled in OPNV WP)
- **Inputs:** proposals from other assistants (MFA framework, TOTP, recovery codes, passkeys, policies), checked against Draco 0.1.49 (`Login\Mfa`, `Challenge`, `Recovery`, `TrustedDevice`, `CoSign`).

## 1. Context

Draco's two-step login sends a six-digit code by e-mail after the right password. Around it there are already: up to three recovery mailboxes, «trust this device for 7 days», a second administrator's co-signature, a lock on privileged accounts and the `DRACO_MFA_OFF` emergency exit. What is missing is a factor that does not depend on e-mail: if the mailbox is stolen, or mail stops arriving, the second step goes with it.

## 2. Decision

Two new factors, next to the e-mail code, for the people Draco's two-step login already applies to.

### Authenticator app (TOTP)

- RFC 6238 as every app expects it: HMAC-SHA1, 6 digits, 30 seconds, 160-bit secret in Base32. Written in Draco (a few dozen lines), tested with the RFC 4226 and RFC 6238 vectors. No library.
- One step either side is accepted (clock drift). The step of the last accepted code is stored per user and any code of that step or an older one is refused, so a code seen over someone's shoulder cannot be used again.
- The secret is stored encrypted with the same AES-256-GCM helper as the SMTP password (key from the site's salts in wp-config.php), bound to the user. A copy of the database alone does not reveal it.
- Set-up, by each person, in **Users → Login app**: a QR code drawn **in the browser** by a small bundled library (MIT, pinned and checked), plus the key to type by hand and an `otpauth://` link for phones. The secret is never sent to any service. The app is only switched on after the person types a correct code from it.
- At login, someone with the app on is asked for the app code first. «Use a backup code» and «Send the code by e-mail instead» stay on that screen: e-mail and the recovery mailboxes remain the way back in.

### Backup codes

- Ten one-time codes, `XXXX-XXXX` from 31 unambiguous characters (no 0/O, 1/I/L), about 40 bits each. Shown once when the app is switched on, with a «download as text» button; stored only as HMAC-SHA256 with a key from the site's salts. Each one works once.
- New codes replace all the old ones. Asking for new codes, or switching the app off, needs a current app code or a backup code.

### Around them

- Trusted devices, co-signature, the privileged-accounts lock and `DRACO_MFA_OFF` do not change. Co-signature still comes first when it is on.
- An administrator can reset another person's app (for a lost phone); the person gets an e-mail and the log says who did it.
- Tries count like the e-mail code: 5 per login, and the address is blocked for 15 minutes after 8 failures in 5 minutes.
- Two-step login still needs working site mail to be switched on: the e-mail code is the fallback and the notices go by mail.

### Shape

`Login\Totp` and `Login\BackupCodes` are pure (no WordPress) and unit-tested. The login screen chooses among the person's factors in a small list (e-mail, app, backup code); passkeys would join that list later without changing the screen's logic.

## 3. Not now

Passkeys (WebAuthn: a bigger piece, next on the plan), SMS (never: SIM swap), requiring the app for some roles (a policy for later, once people have it), push approvals.

## 4. Delivery

1. This ADR, `Totp` and `BackupCodes` with their tests.
2. Storage (encrypted secret, last step, hashed codes) and the **Users → Login app** screen: set-up with QR, confirm, backup codes, switch off; administrator reset.
3. The login screen: app code first, backup code, e-mail as fallback.
4. Texts and translations in the release.

## 5. Notes from the implementation

- Wrong app or backup codes at login also count per person (5 in 15 minutes, whatever the login attempt); past that only the e-mail code is offered. Tries per login stay at 5.
- Each step and each backup code is also counted once in the counters table, so two requests at the same moment cannot both use one code.
- The backup codes just made are kept 10 minutes, encrypted, only to show them once after the redirect.
- If the salts change, the secret can no longer be read: the app counts as off (e-mail takes over) and the screen asks to set it up again.
- The QR library is loaded only while a set-up is under way, from `assets/lib/` (the ZIP check refuses any `vendor/` path).
- A recovery e-mail is still required before the dashboard, as before: the app does not replace it.
