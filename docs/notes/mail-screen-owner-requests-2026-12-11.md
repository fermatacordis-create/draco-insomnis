# Owner requests — mail screen (2026-12-11)

Two small changes the owner asked for on the Site mail screen
(`wp-admin/admin.php?page=draco-insomnis-mail`). Relayed by the OPNV/Kuxu
session; the owner's own words, with what I found in 0.4.7. Not decisions —
check with the owner where noted.

## 1. Approved e-mails: list + delete

The owner wants a **list of approved e-mails with an option to delete them** on
this screen.

He did not say which list. My reading: the addresses that **confirmed a form or
sign-up** through the Gate. Today they only appear, one by one, under *Recent
messages* as `Sent · confirmed` (`Mail/Admin.php`, `Gate\Store::statuses`), and
the only action is to **block** one. If that is the list he means, add a grouped
view of confirmed/approved addresses with delete. If he means another list
(e.g. recovery mailboxes, allowlisted senders), confirm with the owner first.

## 2. Mail test must prove the message arrived

Step **"2. Test"** marks **"Passed"** as soon as the server **accepts** the
message. `Settings::tested()` only stores a fingerprint of the connection
(`Mail/Settings.php`); nothing proves the mail was received.

The owner wants:
- the test to **send a code** and not count as passed until the user **types
  that code** back on the screen — so we know the mail is really delivered;
- to **insist harder on a sender from the site's own domain** (today there is
  only a soft notice when the sender is off-domain, in `Mail/Admin.php`).

Rationale (owner): as it stands a user can fool the system and mark a test as
passed without receiving anything, and **login codes and approvals depend on
this mail** — so a false "Passed" leaves the install exposed.
