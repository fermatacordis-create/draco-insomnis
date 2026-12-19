# ADR 0022 — Strong login with the least friction; co-signature only when chosen

- **Status:** proposed, 2026-12-19, for the owner's review. Implemented and not released: step 0 (the approval-link fix, #243) and step 1 (only other administrators co-sign, the approver proves who they are, reloading does not resend). The rest is a decision, not code.
- **Scope:** Draco Insomnis for WordPress, standalone and bundled in OPNV WP: how people log in, recover access and confirm sensitive actions. It does not cover OPNV's own ADRs or the Mini PC.
- **Follows:** ADR 0003 (login app and backup codes), ADR 0009 (passkeys), ADR 0017 (confirmation before changing code), ADR 0018 (recovery file), ADR 0019 (strict mode), ADR 0020 (passkey then co-signature once a week).

## Principle

> Draco Insomnis must give strong security with the least possible friction. Nobody should need to switch protection off to work comfortably.

If keeping protection on is harder than switching it off, people switch it off. Every login screen and option is judged against this.

## Context

On 2026-12-18 the owner could not get into masajesmenorca.es:

- **The approval link was not sent.** Co-signature was on. The e-mail approval went only to recovery e-mails 2 and 3 *of the account logging in*. The second administrator account had none, so nothing was sent. The page then said «wait a few minutes and try again», which could never work.
- **The passkey did not get in.** That account had no passkey registered.
- **One crowded panel.** The login screen showed the person's fields, the second administrator's fields, the approval button, the passkey button and the recovery link all at once.

The owner's conclusion: Draco should not make two administrators approve each other to log in every day. It should offer fast, strong login (passkeys first), with the co-signature as an option for the sites that really need two people.

## Decision

### What each case uses

| Situation | Login |
|---|---|
| A single administrator | Passkey with user verification (fingerprint, face or PIN). |
| Several administrators | Each one logs in on their own, as above. Having several administrators never turns the co-signature on. |
| Co-signature switched on by the site | The person's own login, **plus** an independent approval by another person (step 0 below). |
| Login with a password | Password **plus** a configured second step: the login app (TOTP), a passkey or the e-mail code. |
| Login without a password | Passkey with user verification **required**. |
| Editors, authors and WooCommerce customers | Their own login only; never a co-signature. Customers keep the shop's normal login (`ShopLogin`). |
| Recovery | Backup codes, recovery e-mails, and for administrators the recovery file (ADR 0018). As a last resort, the `wp-config.php` defines. |

### Precise points

1. **A synced passkey with user verification is two-factor.** It proves something you have (the device and the key inside it) and something you are or know (fingerprint, face or PIN). Being synced through a password manager or the phone's account does not make it a single factor.
2. **WebAuthn cannot prove two devices or two people.** Two passkeys may live on the same phone. So Draco never claims that «two passkeys» means «two people». When the co-signature is on, it requires:
   - two distinct administrator accounts;
   - two independent logins, one per account;
   - an approval bound to *this* login attempt (its own `auth_id`, browser and address);
   - single use and a short expiry (10 minutes). A used, expired or forwarded link does nothing.
3. **Trusted device: 7 days, per account and per browser.** It skips only the second step, never the co-signature (ADR 0020 keeps its own weekly option). It ends early when the password or the e-mail of the account changes, and when the person removes their trusted devices. *To add:* it should also end when a passkey or the login app is added or removed, and when the account's role changes.
4. **Sensitive actions ask again.** Installing, updating or editing plugins and themes, and changing roles, ask for a fresh passkey, login-app code or e-mail code (ADR 0017), even on a trusted device. A single administrator uses this instead of a co-signature.
5. **Emergency recovery never depends on another administrator.** Backup codes, the recovery file and the defines work for a person who is alone. Recovery by e-mail is weaker than a passkey (whoever controls the mailbox gets in), so it should come with an extra brake: a backup code, or a wait with a notice to the other administrators. *To decide when the redesign is built.*
6. **No profiling.** «New device» means only «a browser without the trust mark». Draco does not use IP geolocation or browser fingerprinting to judge risk: they cause false alarms and conflict with the GDPR.
7. **Abuse and enumeration.**
   - Approval links: limited per account and per hour; one link per recipient; only its hash is stored; every link of a request dies when one is used.
   - Login errors: the co-signature page answers «could not be verified» for a wrong user and a wrong password alike.
   - *To check in the redesign:* that the passkey button and the «lost access» page answer the same whether the account exists or not.

### Co-signature (what stays, what changes)

The co-signature stays **optional and off by default** (`draco_cosign_enabled = no`), for sites where the client's account and the agency's account belong to different people.

**Step 0 — the approval-link fix (#243).** When the co-signature is on:

- **Who receives the link.** It goes to every *other* administrator who could co-sign by hand. An administrator counts if they still hold `manage_options`, are approved by the account lock when that is on, and are not marked as a service account. (Step 0 also sent it to recovery e-mails 2 and 3; step 1 stopped that.)
- **No self-approval.** No address of the account logging in ever receives the link, not even when it was saved as a recovery e-mail. A link opened in a browser logged in as that same account cannot approve. An administrator who lost the role before pressing «Approve», or before the login picks the approval up, does not count.
- **Clear errors.** The page says *why* nothing was sent: nobody to send it to (with the way out), too many requests this hour, the step expired, or the site could not send any e-mail. If no e-mail left, the page does not wait for an approval that cannot come.
- **Recovery kept.** Recovery e-mails 2 and 3 keep their own role: getting back in. (In step 0 they also received the approval link; step 1 stopped that.)
- **Audit:**
  - `login:cosign_mail` keeps the requester, the number of recipients, who received it and the result;
  - `login:cosign_decision` keeps who approved or rejected and the decision;
  - `login:cosign_success` keeps the approving administrator's account.
- **Tests:** `tests/integration/CoSignTest.php` covers each point above, including the masajesmenorca.es case.

**Step 1 — co-signature means another person (owner's review of 2026-12-19).**

- **Only another administrator co-signs.** Recovery e-mails 2 and 3 no longer receive the link nor approve: they may be the same person's other mailboxes, and then the person would approve themselves. They stay a way to *recover* access, not to co-sign. A week remembered from a recovery mailbox before this change no longer counts.
- **Alone, nobody is locked out.** An administrator with no other administrator who could approve is not asked for the co-signature: they keep their own two steps. The settings screen says so, and co-sign cannot be switched on by an administrator who is alone.
- **The approver proves who they are.** Opening the link still approves nothing. To press «Approve», the administrator must also be logged in as themselves, or use their passkey, or type their password on that page. The password of the person signing in, an application password or the link alone do not count. This page opens no session. Failed attempts count towards the same limit as the co-signature (5 in 15 minutes per address). «It was not me» needs no proof: it only stops the sign-in.
- **Reloading does not resend.** After «Send the approval link», the page opens again as a plain page load. Reloading it (F5) does not send new links, and does not cancel an approval already given.

### The redesigned login (decided here, built later, each step with the owner's go)

1. **One panel for one person:** username or e-mail and password; «Log in with a passkey»; «Send me a link»; «Lost your password?»; «Back to the site». No second person's fields on the first screen.
2. **Second step after the first:** a passkey, a login-app code or an e-mail code, whichever the account has. Someone who logged in with a passkey is not asked again.
3. **The co-signature, only if the site turned it on:** on its own page after the person's login, with the approval link to the other administrators (step 0) or another administrator typing their own details.
4. **The trust revocations still missing** (point 3) and the brake on e-mail recovery (point 5).
5. **Helping people keep protection on:** the account page shows which ways in each person has, and suggests a passkey or backup codes when only one is left.

## Consequences

- masajesmenorca.es, and every site like it, can log in with the co-signature on, as long as there is another administrator. An administrator who is alone keeps their own two steps.
- Other administrators receive approval e-mails they did not get before. Each e-mail says why they receive it, and every request is limited per hour.
- The default does not change: the co-signature stays off unless a site turns it on.
- No new outside service: approvals use the site's own e-mail, as before.

## Not in this ADR

- Physical administration keys for servers (PAS). That is a separate, independent project, outside this repository.
- Any change to the live sites: steps 0 and 1 reach them only with a release and the owner's go.
