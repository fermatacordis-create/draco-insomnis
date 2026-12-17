# ADR 0020 — The passkey goes straight to the co-signature, and that one can be asked once a week

- **Status:** proposed, 2026-12-16. Implemented on `feat/cosign-weekly`, not released.
- **Scope:** Draco Insomnis for WordPress, standalone and bundled in OPNV WP. Only the administrator co-signature (Login → «Administrator co-sign»).
- **Follows:** ADR 0003 (second step), ADR 0009 (passkeys). Keeps the co-signature itself as it is.

## Context

The owner's question of 2026-12-16: «why does Draco not ask only for the passkey, and for the second administrator only once a week?»

With the co-signature on, two things made every login long:

1. «Log in with a passkey» was refused: the person was sent back to type the password, then the co-signature, then the same passkey again.
2. A second person was needed at every single login, even on the computer used all day. People answer that by switching the co-signature off, or by knowing both passwords.

## Decision

1. **The passkey leads to the co-signature.** A passkey already counts as both of the person's own steps (it checks the fingerprint, face or PIN). After it, only the co-signature is asked; once approved, the session opens. The password is never asked and the passkey is asked once. This is not an option: it removes no step.
2. **An option, off by default:** «Ask for the second approval once every 7 days on each device». After a login that was really co-signed and completed, that browser is not asked for the co-signature for 7 days.

### What never changes

- Each login needs the passkey, or the password **and** the code. While the co-signature is remembered, «Trust this device» does not skip the code: otherwise the password alone would open an administrator's account.
- A new browser or device always needs its own co-signature.
- The account lock, the blocked addresses and other plugins' checks run before, as always.

### When the week ends early

- the password or the e-mail of the account changes, in whatever way;
- whoever approved is no longer an administrator, or the account lock does not approve them; or no recovery mailbox is left that could approve;
- the option, the co-signature or the e-mail code is switched off. Switching off the option or the co-signature forgets every device.

It does not renew itself: logging in during the week does not extend it.

## How

- `CoSignMemory` keeps a random token in a cookie (HttpOnly, one per account) and only its keyed hash on the account, five devices at most, with who approved and a keyed hash of the password hash and e-mail.
- It is written in `CoSign::markMfaCompleted()`, when the login is complete: a co-signature whose second step failed is not remembered.
- `PasskeyLogin::proven()` tells the co-signature that this very request checked a passkey of that account. It is a value in memory, never a cookie. If the co-signature's filter is missing, the passkey login is refused.
- Log: `login:cosign_remembered` each time the co-signature is not asked because of this.

## Risks accepted with the option on

Someone who takes the person's device **and** can unlock their passkey (or knows the password and reads the code) gets in without a second person for up to 7 days. That is why it is off by default, and why the approver is told, in the e-mail and on the screen, that the approval lasts 7 days on that device.
