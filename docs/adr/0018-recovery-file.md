# ADR 0018 — Getting back in by uploading a file to the server

- **Status:** DRAFT / proposed, 2026-12-11. Written at the owner's request; not accepted, not implemented. Four decisions are the owner's (see *Open questions*). Numbered after 0017 (open in #213).
- **Scope:** Draco Insomnis for WordPress, standalone and bundled in OPNV WP. The login of one person who has lost their passkey, login app and recovery mail. Not the server edition, which already has ADR 0014, and not the other CMS editions yet (see *Not now*).
- **Follows:** ADR 0003 (second step), ADR 0009 (passkeys), ADR 0014 (the uploaded file is a ticket). Sits beside ADR 0017, which gates code changes after login.

## Context

The owner's notes of 2026-12-11:
1. a passkey must work without recovery e-mails 2 and 3; a secure, personal method should not depend on a mailbox;
2. can a passkey be recovered? It should be in the documentation;
3. «what if we used the same system we put on the servers: a file that has to be uploaded to the server?»

Today a person locked out of their own site has these ways back:

| Way back | What it needs | Problem |
|---|---|---|
| Backup code | a code saved earlier | many people never save them |
| Code by e-mail, recovery e-mails 2 and 3 | a mailbox that works | the site's mail often does not leave (vox, 2026-12-11: `admin_email` pointed to a mailbox that does not exist) |
| Another administrator removes the passkey | a second administrator | most small sites have one |
| `DRACO_MFA_OFF`, `DRACO_COSIGN_OFF`, `DRACO_LOCK_OFF` in `wp-config.php` | server access | switches a whole layer off **for everyone** until someone remembers to remove the line |

The last row already trusts «whoever can write next to `wp-config.php` owns the site». That is right: such a person can already change any file of the site. But the switches are blunt. They are a door left open, not a key used once.

The same proof is used elsewhere for the same reason: Google Search Console and Let's Encrypt ask for a file on the server, and ADR 0014 uses a signed ticket file for the server set-up. Nothing here is new; the decision is how to apply it narrowly to one login.

## Decision

A person who cannot complete the second step can ask for a **recovery file**. They upload it to the server; Draco checks it and lets **that person** in **once**, then asks them to set up a new passkey. Nothing stays switched off.

### The flow

1. **Ask.** On the second-step screen, under «Use a backup code» and «Send the code by e-mail», a new link: «I have access to the server (FTP or file manager)». It shows:
   - the exact file name, `draco-recovery-<id>.php`, where `<id>` is 20 random lower-case letters and digits;
   - the exact content to save in it (a button downloads it ready-made);
   - the folder: the one that holds `wp-config.php`;
   - a countdown of 15 minutes.
2. **Upload.** The person uploads the file with FTP or Hostinger's file manager.
3. **Check.** They press «I have uploaded it». Draco checks everything in *What Draco checks*.
4. **In, once.** The person is logged in with a recovery session. Before any other admin page they must add a new passkey (or the login app). The page lists their old passkeys with a «Remove» button, for the lost phone.
5. **Clean up.** Draco deletes the file. If the host does not let it, the page says «delete `draco-recovery-<id>.php` now» and the file is useless anyway: its code is spent.

### The file is a ticket, not code

As in ADR 0014, the file runs nothing. Its whole content is:

```php
<?php http_response_code(404); exit; // draco-recovery v1 <user id> <code>
```

- If the web server ever runs it, it answers 404 and shows nothing.
- `<code>` is 256 random bits, shown on screen once. Draco keeps only its hash (HMAC-SHA256 with a key from `wp-config.php`), tied to the user, the request and the browser that asked (a `__Host-` cookie, as in ADR 0014).
- LF line ends are checked loosely (CRLF accepted), so an FTP upload in ASCII mode does not break it.

### What Draco checks (nothing in the request is trusted)

- **Place:** only the folder of `wp-config.php` (`ABSPATH`, or its parent when `wp-config.php` lives there). Never `wp-content/uploads` or any folder the site writes to on its own. A weak plugin that lets visitors upload images cannot be used to plant the file.
- **The file:** a plain file, not a link; at most 1 KB; its first line is exactly the content shown.
- **Timing:** its `ctime` (the upload time, which FTP clients cannot set back) is after the request and within 15 minutes of it.
- **Match:** the code in the file matches the hash of **this** request, for **this** user, from **this** browser.
- **Once:** a request is spent at the first success, and at the fifth failed check. A new request cancels the old one.
- **Rate:** at most 3 requests per user per hour, and 10 per site per hour, so the screen cannot be used to flood anyone with notices.

### What it opens, and what not

- It opens **one login, for one user**. It does not touch the firewall, the account lock, co-sign or the other users.
- It works only for accounts the account lock already approves (`AccountLock::approved`). An account that is not approved cannot use a file to become one.
- It replaces only the **second step**. Whether the password is also asked is an open question (see below).
- During the recovery session the person can set up a passkey, the login app, backup codes and their recovery e-mails. The session ends when they finish or after 15 minutes.

### Who is told

- A mail to the person and to every approved administrator: «<user> got back in by uploading a file to the server, at <time>, from <address>». If mail does not leave, it stays in the log.
- A line in Draco's log for each request, each failed check and each success.
- When the Draco agent reports to the Hub (ADR 0013), the success goes in the report.

### Documentation: can a passkey be recovered?

The readme and the help screen get an answer, in plain words:
- **A passkey saved in a phone or computer account** (iCloud Keychain, Google Password Manager, 1Password, Bitwarden…) comes back by itself when you sign in to that account on a new device.
- **A passkey on a security key** (a USB or NFC key, like the old dongles that protected software) cannot be copied or recovered: that is its strength. If it is lost, it is gone.
- **So:** add **two** passkeys (for example the phone and a security key, or the phone and the computer), and save the backup codes.
- **If everything is lost:** another administrator can remove your passkeys, or you can get back in by uploading a file to the server (this ADR).

## Why not just the `*_OFF` switches

They stay, for when the site itself is broken. But for a lost passkey the recovery file is better:
- it lets in one person, not everyone;
- it closes by itself: nothing to remember to remove;
- it leaves a record and tells the other administrators;
- it needs no editing of `wp-config.php`, where one typo stops the whole site.

## Open questions (the owner's)

1. **Password too?** (a) File **and** password: the file only replaces the second step. (b) File alone: it also lets the person set a new password. Server access already beats the password, so (b) adds no risk, and it is the only way back for someone who lost both passkey and mailbox. **Recommended: (b)**, with the mail to every administrator.
2. **On by default?** It only helps someone who already controls the server. **Recommended: on**, with a switch to turn it off (`draco_recovery_file`).
3. **Who may use it?** Only approved privileged accounts, or everyone with a second step (shop customers too)? **Recommended: approved privileged accounts.** Other people ask an administrator.
4. **Time:** 15 minutes to upload and 15 minutes of recovery session. Longer for people who are slow with FTP?

## Related, not decided here

- **Note 1 (passkey without recovery e-mails 2 and 3):** today only co-sign demands them (`src/Login/Admin.php`). With this ADR the person always has a way back without mail, so co-sign could accept «a passkey plus the recovery file» instead of the extra e-mails. To be decided with ADR 0017.
- **ADR 0017** lists «an emergency `wp-config.php` define» to lift its gate. The recovery file could be offered there too, so the gate is never fully switched off.

## Tests (to write with the implementation)

- Unit: the file name, content, hash, timing, once, rate and place checks, each with its refusal.
- Integration in a throwaway WordPress:
  - a file in `wp-content/uploads` is refused;
  - a file older than the request is refused;
  - a link is refused;
  - another user's file is refused;
  - another browser is refused;
  - a used code fails the second time;
  - success → the recovery session cannot reach any admin page before a new passkey exists;
  - success → the mail and the log line exist, and the file is gone.

## Not now

- The Laravel edition and the other CMS editions: the same flow, later, once the WordPress one is accepted.
- Multisite: the folder is shared by the whole network, so a recovery there would have to be limited to super admins. Later.
