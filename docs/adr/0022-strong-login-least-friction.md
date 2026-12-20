# ADR 0022 — Strong login with the least friction; co-signature only when chosen

- **Status:** proposed, 2026-12-19, for the owner's review. Implemented and not released: step 0 (the approval-link fix, #243) and step 1 (only other administrators co-sign, the approver proves who they are, reloading does not resend), merged; steps 2, 3 and 4 (the three independent reviews, #245), not merged. The rest is a decision, not code.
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

### Hierarchy of ways in (owner's decision, 2026-12-20)

*Documentation only: decided, not built. Each build step below needs the owner's go.*

Draco offers **alternatives, not a chain**. Having five ways in never means passing five checks: a person passes one first step and, when the site asks for it, one second step. Security follows the risk of what is done, not the number of mechanisms available.

| Order | Way | What it is for | When it is offered |
|---|---|---|---|
| 1 | Passkey with user verification | The main way in, and the confirmation of sensitive actions. It counts as both steps. | First, whenever the account has one. |
| 2 | Trusted device (7 days) | Not asking the second step again on a browser that already passed it. | Only after a complete login on that browser. |
| 3 | Login app (TOTP), or a backup code in its place | The second step on another computer, or when the passkey is not at hand. | When the account has it. |
| 4 | E-mail code | The second step when nothing above is at hand. | When the e-mail code is on. |
| 5 | Recovery: recovery e-mails, backup codes, the recovery file, the `wp-config.php` defines | Getting back in after losing the usual ways. Not for everyday logins. | Only from «Lost access». |
| Apart | Co-signature | Another person's approval. Not a factor of the person logging in. | Only when the site switched it on and someone can approve. |

**Rules.**

1. **One first step, one second step.** Each screen shows first the way the account prefers (the passkey, when there is one), then a short «Use another way» with the others that account has. The person chooses. Draco never sends someone to their phone when they have a valid passkey.
2. **A passkey with user verification is both steps** (precise point 1): no code follows it.
3. **The trusted device skips only the second step.** It never skips the first step or the co-signature. It ends as point 3 says, and with the revocations still to add.
4. **Recovery stays independent.** A recovery path gets the person back in. It never approves anything and never gives more than a normal login:
   - a login after an e-mail reset still meets the co-signature when it is on, and the brake of point 5;
   - a reset password waits a day before it can approve someone else's sign-in (PR #245);
   - the recovery-file session stays confined, and when it ends, the sessions opened during it end too (PR #245, W8).
5. **The co-signature is not a factor.** It never replaces the person's own steps, and they never replace it. It applies only when the site switched it on and someone can approve. If no possible co-signer is eligible, the administrator logging in keeps their own two steps (PR #245: A1, W1). Nobody is locked out waiting for someone who cannot approve. Not eligible means one of these:
   - no passkey or login app;
   - one added less than a day ago;
   - only the login app, with a password or e-mail changed less than a day ago.
6. **Nothing legitimate is removed.** These all stay as ways in: the password with a second step, the e-mail code, backup codes and the recovery file. «Passkey first» is an order of presentation, not an obligation. An account that wants only its passkey can already ask for it («This account confirms only with its passkey»).
7. **Confirmations after login follow the same order:**
   - first the passkey, then a login-app code, then an e-mail code where ADR 0017 allows it;
   - ordinary administration keeps its 10-minute window;
   - critical operations and maintenance mode are in ADR 0023.
8. **The existing rules stay.** The co-signature fixes of PR #245 (steps 2 to 4: the approver's own settled factor, one answer for every refusal, nobody locked out by a co-signer's new password) are not reopened by this hierarchy. It only orders what is offered.

**A known defect, to fix in the first build step.** On the second-step passkey page, two things lose the trust choice:
- the passkey starts at once, before «Trust this device for 7 days» can be ticked;
- switching from the code to «Use my passkey instead» loses a tick already made, because they are two forms.

The trust choice must be offered before the passkey starts, and kept across the switch.

**Order of work (each step with the owner's go):**
1. The login flow of this hierarchy, and the trust-choice defect above.
2. One place to see and revoke trusted devices, with the 7-day expiry and the missing revocations of point 3.
3. Authentication, recovery and co-signature kept apart on screen and in the code, as the rules above say.
4. Per-operation confirmation of critical actions (ADR 0023).
5. Maintenance mode (ADR 0023).
6. The settings grouped in five parts:
   - Access: ways in, passkeys, trusted devices;
   - Recovery: e-mails, backup codes, the recovery file;
   - Authorisations: confirmations and co-signature;
   - Maintenance;
   - Audit.

   Then complete walkthroughs of every path in a throwaway WordPress.

**OPNV Civil Code (CC-001, Libro XIII).**
- Art. 96 (least intervention): one second step, the least burdensome that reduces the risk.
- Art. 97 (explicit transitions): the build records which way was used at each step, never assumed.
- Art. 109: the risk of inaction counts too. If protection is harder to keep than to switch off, people switch it off.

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

**Step 2 — closing the external review (findings 1–7, 2026-12-19).** An independent review of steps 0 and 1 showed that someone who reads the approver's mailbox could still approve: a lost-password reset gives a new password, and the password alone approved. Step 2 closes that and six smaller findings.

- **A password alone never approves (finding 1).** To approve by the link, the administrator uses their passkey, or types their password *and* a code from their login app (or a backup code). Being logged in no longer counts on its own: that session may come from a reset password. Co-signing by hand on the login screen also asks for the login app code.
- **Only administrators who can prove it co-sign.** An administrator counts as a co-signer only with a passkey or the login app. If nobody else qualifies, the administrator signing in keeps their own two steps (never locked out). The settings screen names the administrators who cannot approve yet.
- **A day after a new password or e-mail, only the passkey approves.** When the approver's password is reset or changed, or their e-mail changes, their password (even with the code) does not approve for 24 hours. Re-hashing an unchanged password at login does not count as a change.
- **Only from the approval page, in that browser (finding 2).** «Approve» and «It was not me» count only when posted from the page the link opened, in the same browser: a random mark in a SameSite=Strict cookie must match a signed hidden field, and the Origin, when the browser sends it, must be this site.
- **Limits that rotation does not escape (finding 3).** Failed attempts count per IPv6 /64 (IPv4 per address) and also per account (10 in 15 minutes stop that account's password, not its passkey). They are reported through `wp_login_failed`, so lockout and monitoring tools see them.
- **«It was not me» is final (finding 4).** That sign-in cannot ask for a new link, and the account gets no approval links for 15 minutes.
- **A co-signature serves one sign-in (finding 5).** It is spent when that sign-in opens its session, also with the e-mail code off. Switching co-sign or the e-mail code on or off ends every pending challenge, link and co-signature.
- **No way around the co-signature (finding 6).** If the co-signature step did not run (its filter was removed), the e-mail code step refuses the login instead of letting the password in.
- **Passwords with quotes or backslashes (finding 7)** co-sign and approve: they are checked as WordPress posts them and as typed.
- **Tests:** `tests/integration/CoSignAuditTest.php` turns each proof of the review into a regression test. The review's six original proofs, run against this step, no longer show a weakness.

**Step 3 — closing the second review (findings A1–A6, 2026-12-19).** A second independent review of step 2 showed that a session, or the mailbox that resets the password, could still approve: it added a passkey from the Passkeys screen and approved with it at once, inside the 24 hours. Step 3 closes that and five smaller findings.

- **A passkey or login app added today does not approve (A1).** A passkey, or the login app, counts for approving and co-signing only one day after it was added; re-doing the app restarts the day. Until then that administrator does not count as a co-signer, so if they were the only one, the administrator signing in keeps their own two steps (never locked out). A passkey the approver already had still approves the day their password changes. Passkeys and apps from before this step have no date of their own and count as before.
- **The co-signature fails closed on its own (A2).** A second guard, separate from the co-signature step, refuses an administrator who needs a co-signature and has none if that step did not run, whether the e-mail code is on or off.
- **Logins proved by another plugin are co-signed too (A3).** When another plugin (a magic link, single sign-on, another passkey plugin) returns the account without its password or Draco's passkey, the co-signature is still asked. Not asked again: the session the browser already has (WordPress's own cookie check) and application passwords, which are for programs and stay outside the co-signature. A plugin that opens a session without going through WordPress's login at all is still outside it.
- **A wrong code answers like a wrong password (A4).** In the co-signature by hand and on the approval page, a right password with a wrong code no longer closes the co-signer's own login app after five tries: both count only in the co-signature's own limits, so no answer or lock tells whether the password was right.
- **Creating or deleting the option ends pending co-signatures (A5)**, not only switching it.
- **The co-signer is reported too (A6).** A failed co-signature on the login screen reaches `wp_login_failed` under the co-signer's username as well as the account signing in.
- **Tests:** `tests/integration/CoSignAudit2Test.php` turns each proof of the second review into a regression test. Its six original proofs, run against this step, no longer show a weakness.

**Step 4 — closing the third review (findings W1–W8, 2026-12-20).** A third independent review found no way to approve or co-sign without the co-signer's own settled factor. It found one lock-out and seven smaller points. The owner's condition for this step: nobody is locked out.

- **A new password never locks the others out (W1).** The login app approves together with the password, so for a day after a new password or e-mail it does not count: an administrator whose only factor is the app stops counting as a co-signer for that day. Whoever has no other co-signer keeps their own two steps for that day instead of waiting for someone who cannot approve. A passkey the co-signer already had keeps them counting. Cost, accepted: whoever resets that password from the mailbox removes the co-signature of the others for a day; each of them still needs their own two steps.
- **A password set directly counts as a new one (W2).** Passwords set by other plugins or scripts (`wp_set_password`) start the same day of waiting. A re-hash of the same password at login does not.
- **Remembered devices end with every switch (W3)**, however it is made (the settings screen, WP-CLI, a script, an import), and also when the «once every 7 days» option itself is switched.
- **A remembered device counts only after Draco's passkey or the password (W4).** A login proved by another plugin is always co-signed, so it never ends with nothing else asked.
- **The co-signature by hand answers the same to every refusal (W5)** and counts each one as a failed attempt: someone who has the primary's password learns nothing about the co-signer's account (whether they have the app, added it today, changed their password or are locked). The log keeps the reason. The message says what to do, never why.
- **Only real co-signers co-sign by hand (W6):** the same list the approval e-mails go to, not a custom role that merely has `manage_options`.
- **The guard's mark lasts one sign-in attempt (W7):** cleared when each attempt starts and when it ends, whatever the outcome.
- **A recovery-file session never becomes a normal one (W8).** The browser's own session is not taken as already co-signed while it is a recovery session. When the recovery ends (logout or its 15 minutes), every session of the account opened during it ends too; sessions from before stay. A new password inside the recovery no longer lifts the confinement.
- **Tests:** `tests/integration/CoSignAudit3Test.php` turns each proof of the third review into a regression test, plus checks that the ordinary paths still let everyone in. Its original proofs, run against this step, no longer show a weakness.

### The redesigned login (decided here, built later, each step with the owner's go)

1. **One panel for one person:** username or e-mail and password; «Log in with a passkey»; «Send me a link»; «Lost your password?»; «Back to the site». No second person's fields on the first screen.
2. **Second step after the first:** a passkey, a login-app code or an e-mail code, whichever the account has. Someone who logged in with a passkey is not asked again.
3. **The co-signature, only if the site turned it on:** on its own page after the person's login, with the approval link to the other administrators (step 0) or another administrator typing their own details.
4. **The trust revocations still missing** (point 3) and the brake on e-mail recovery (point 5).
5. **Helping people keep protection on:** the account page shows which ways in each person has, and suggests a passkey or backup codes when only one is left.

## Consequences

- masajesmenorca.es, and every site like it, can log in with the co-signature on, as long as there is another administrator with a passkey or the login app. An administrator who is alone keeps their own two steps.
- Since step 2, an administrator without a passkey or the login app no longer co-signs. On a site where that was the only co-signer, the other administrator goes back to their own two steps until the co-signer adds one. Since step 3, a passkey or app counts from the day after it is added.
- Since step 3, a plugin that logs administrators in by other means (single sign-on, magic links) asks for the co-signature too when co-sign is on.
- Since step 4, a co-signer whose only factor is the login app does not count for a day after a new password or e-mail; nobody waits on them meanwhile. Ending a recovery-file session also ends the sessions opened during it.
- Other administrators receive approval e-mails they did not get before. Each e-mail says why they receive it, and every request is limited per hour.
- The default does not change: the co-signature stays off unless a site turns it on.
- No new outside service: approvals use the site's own e-mail, as before.

## Not in this ADR

- Physical administration keys for servers (PAS). That is a separate, independent project, outside this repository.
- Any change to the live sites: steps 0 to 4 reach them only with a release and the owner's go.
