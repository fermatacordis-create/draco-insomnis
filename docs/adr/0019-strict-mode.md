# ADR 0019 — Strict mode: Draco's settings change only with a file on the server

- **Status:** ACCEPTED by the owner, 2026-12-12 ("sí, modo estricto como propones, go").
- **Scope:** the WordPress plugin. Builds on the recovery file of ADR 0018.

## Context

Draco protects logging in (co-signature, second step, account lock) and, with ADR 0017, will ask for a
passkey before code changes. Still, a person who gets into the dashboard as an administrator (a stolen
session, or a stolen passkey) could switch Draco's protections off, trust a malicious theme in Vigía,
remove the owner's passkeys or deactivate Draco. The owner asked for a "scrupulous" mode where Draco's
configuration cannot be touched unless a file is uploaded to the server.

## Decision

A **strict mode**, off by default, that the owner switches on per site.

While it is on and **locked**:
- The saves of Draco's screens are refused (the admin-post actions of the shield, forms, two-step login,
  firewall, anti-copy, Vigía and site mail), and so are removing someone else's passkeys or login app.
  The screens can still be read; a banner says why.
- Draco cannot be deactivated or deleted from the dashboard, nor the plugin that bundles it (OPNV). Any
  other way a person in the dashboard switches it off (REST API, another plugin) leaves it active.
- Each person's own passkeys, login app and recovery e-mails stay theirs to manage.
- Draco's own automatic changes, cron, WP-CLI and updates are not touched: the gate looks only at what a
  logged-in person does in the dashboard.

To **unlock**: Draco → Strict mode → «Unlock with a file». Draco shows a one-time file
(`draco-unlock-<id>.php`, the same ticket format as ADR 0018 with its own tag, so neither kind passes for
the other). It is uploaded next to wp-config.php within 15 minutes; then the settings are open for
**15 minutes, for that person, in that session**. The file is deleted (or the person is told to delete
it), and every approved administrator and the owner get an e-mail. «Lock now» ends it early.

- Only administrators the account lock approves may unlock, switch on or switch off.
- **Switching it off needs the file too** (it is a setting like the others).
- Switching it on needs nothing extra (it only adds protection), and is told by e-mail.
- Emergency: `define('DRACO_STRICT_OFF', true);` in wp-config.php, which also needs the server.
- Five wrong tries end the request; three requests per person per hour.

## Not covered here

- Uploading a replacement copy of Draco as a ZIP: ADR 0017 holds every code upload for confirmation.
- Settings outside Draco (site e-mail, roles…): the account lock's freeze and ADR 0017.

## Consequences

- A stolen session, password or passkey can no longer switch Draco off or weaken it; it takes the hosting.
- Cost: each change to Draco needs FTP or the hosting file manager. That is why it is off by default.
- If the owner loses access to the hosting, Draco's settings stay as they are until it is recovered.
