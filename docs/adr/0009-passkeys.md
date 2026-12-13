# ADR 0009 — Passkeys (WebAuthn): a second step, and logging in without a password

- **Status:** implemented in 0.3.0, 2026-11-30 (#162 verifier, #163 WordPress, #164 Laravel; translations in the release). Accepted by the owner on 2026-11-30. They chose both uses (second step and login without a password) and both editions at once (WordPress and Laravel). Step 7 of the plan agreed on 2026-11-29.
- **Scope:**
  - Draco Insomnis for WordPress, standalone and bundled in OPNV WP.
  - The Laravel edition (`cms/laravel`), which the Identity Hub can use.
- **Follows:** ADR 0003, which left passkeys «next on the plan» and shaped the second step so they could join it.

## Context

Draco's second step sends a code by e-mail, or asks for the authenticator app (ADR 0003). Both can be phished: someone who gets a person onto a copy of the login page can ask them for the code and type it on the real site at once.

A passkey cannot be phished that way:

- the browser only uses it on the site it was made for;
- it signs a fresh challenge from the server;
- the private key never leaves the phone, the computer or the security key;
- the server only keeps a public key, so a copy of the database gives nothing to log in with.

Browsers and phones have supported passkeys for years (WebAuthn Level 2/3, synced passkeys in iCloud Keychain, Google Password Manager and others).

## Decision

### One verifier, written in Draco (`src/Core/WebAuthn`)

- **Pure PHP, no WordPress, no Laravel, no library.** It sits next to the other shared code and is unit-tested. It needs only `openssl`, and `sodium` for Ed25519, which PHP 8 ships.
- **What it reads:**
  - a small CBOR decoder;
  - COSE public keys: ES256 (P-256), RS256 and EdDSA (Ed25519), the three that browsers and authenticators use.
- **Checks when a passkey is added:**
  - the client data type, challenge and origin;
  - the hash of the site's name (the RP ID);
  - the «user present» flag, and «user verified» when it is asked for;
  - the algorithm is one of the three.
- **Attestation is not checked** («none»), as Google, Apple, GitHub and most sites do. Draco does not care which maker built the authenticator, and checking it would need a list of makers' certificates kept up to date.
- **Checks at each login:**
  - the same checks of client data, site name and flags;
  - the signature over `authenticatorData ‖ SHA-256(clientDataJSON)`;
  - the counter, when the authenticator has one: a counter that goes back means a copied key, and is refused.
- **Challenges:** 32 random bytes, used once, valid for 5 minutes, kept on the server and tied to what they are for (adding a passkey, a second step, or logging in without a password).

### WordPress

- **Users → Passkeys**, for each person:
  - add a passkey and name it («iPhone», «YubiKey»);
  - see when each was last used;
  - rename or remove one; removing one asks for a fresh passkey or for the password.
  - Each person can have up to 10.
  - An administrator can remove another person's passkeys (lost phone): the person gets an e-mail, and the record says who did it.
- **Second step:** for someone with a passkey, after the password the login screen asks for the passkey first. «Use the app», «Use a backup code» and «Send the code by e-mail» stay there, as ADR 0003 planned.
- **Login without a password:** a «Log in with a passkey» button on the login screen.
  - The passkey must check the person (user verification: fingerprint, face or PIN), so it counts as both steps.
  - It goes through WordPress's own login (the `authenticate` filter and `wp_signon`), so the session, «Remember me», the `wp_login` action and other plugins' checks work as usual.
  - What Draco adds around the login still applies:
    - an address blocked for failures is refused;
    - an account the lock on privileged accounts refuses is refused;
    - an account that needs a co-signature is sent to log in with its password, which then asks for the co-signature and for the passkey as the second step;
    - the record notes each login with a passkey.
  - It only works for people who have a passkey, and the site owner can switch the button off (Two-step login).
- **Storage:** user meta, as the app secret. The public key is not secret, so it is not encrypted. A random user handle per person (not the user ID, which would tell the authenticator the account's number) finds the account when logging in without a password.
- **Tries** count like the other second steps: 5 per login, and the address is blocked for 15 minutes after 8 failures in 5 minutes.
- **Nothing leaves the server.** The browser talks only to the site.
- **Rules that stay:** `DRACO_MFA_OFF` still switches the second step off, and working site mail is still needed before two-step login is switched on (e-mail stays the way back in).

### Laravel

The Laravel edition has no login screen of its own: the application has one (the Identity Hub uses Laravel's own). So Draco gives the pieces, and the application puts them where its login is.

- **A migration:** `draco_passkeys` (user, credential ID, public key, algorithm, counter, name, created, last used) and the user handle.
- **Routes** under `/draco/passkeys`, with names and middleware that can be changed:
  - options and verification to add a passkey (logged in);
  - to log in without a password (guest);
  - to confirm with a passkey (logged in: a second step or a re-check before something sensitive).
- **A small script** (`draco-passkeys.js`, no build step) and a Blade component with the button and the list. Applications that use neither can call the routes from their own JavaScript.
- **Logging in without a password** calls `Auth::login()` on the user it finds, and fires the same events as Laravel's own login.
- **The second step** is a middleware, `draco.passkey`. It sends a logged-in user who has passkeys to confirm one before going on, once per session.
- **Config:** `draco.passkeys.enabled` (off by default), the RP ID and origins (from `APP_URL` by default), user verification, and the user model.
- **Tests** with the same vectors as WordPress.

### Tests

- **The verifier:**
  - registration and login vectors made in the tests with real keys (P-256, RSA 2048, Ed25519) and a small CBOR encoder;
  - each check failing on its own: wrong challenge, origin, site name or flag, a broken signature, a counter going back, an algorithm Draco does not know;
  - a vector recorded from Chromium.
- **End to end in Chromium,** with its virtual authenticator (DevTools `WebAuthn` domain), in WordPress and in a Laravel app:
  - add a passkey;
  - use it as the second step;
  - log in without a password;
  - remove it;
  - co-signature and the lock still apply.

## Delivery

1. This ADR and the verifier (`src/Core/WebAuthn`) with its unit tests.
2. WordPress: storage, **Users → Passkeys**, and the second step.
3. WordPress: «Log in with a passkey».
4. Laravel: migration, routes, script, component, middleware, tests.
5. Texts, translations, README and readme.txt, the privacy page («nothing leaves the server»); release 0.3.0.

## Addendum (13-dic-2026): «Log in only with my passkey»

**Why.** With a passkey, the password alone was never enough: the login asks for the second step. But
that step can also be the code by e-mail or the login app, so a stolen password **and** a stolen mailbox
(or an app enrolled by the thief) still open the account.

**What.** A person who has a passkey may choose, in Users → Passkeys, that their account opens only with
it (`PasskeyOnly`, user meta `_draco_passkey_only`):

- After the password, the second step is only the passkey: no code by e-mail, no login app, no backup
  code, and a trusted device is not enough. A form that asks for another way is refused and the passkey
  step starts again. «Log in with a passkey» works as before.
- The confirmation before changing code (ADR 0017) takes only the passkey too.
- Switching it on needs the password and a box ticked under two warnings: never add a passkey on a device
  other people use (anyone who can unlock it could log in), and the way back if every device is lost.
  Switching it off needs the password. The person is told by e-mail both times.
- It is never imposed, and it ends by itself with the last passkey: removing it, or an administrator
  removing the passkeys for a lost phone, switches it off. For an administrator, the recovery file
  (ADR 0018) is also a way back. A site can refuse it with `draco_insomnis_passkey_only_allowed`.
- Application passwords (integrations) are not changed: they are their own credentials, made from the
  dashboard behind the confirmation.

The warning about shared devices is also shown above «Add a passkey» and in WooCommerce's invitation.

## Not now

- **Passkeys required for some roles:** a policy for later, once people have them.
- **Checking attestation or allowing only some makers:** a business setting, not needed here.
- **Passkeys in the server edition and in the other CMSs:** they have no login of their own in Draco.
