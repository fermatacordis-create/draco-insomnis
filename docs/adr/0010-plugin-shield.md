# ADR 0010 — Plugin shield: virtual patching for plugins with a known vulnerability

- **Status:** implemented in 0.3.1, 2026-12-01 (#166; translations in the release). Accepted by the owner on 2026-12-01. They chose:
  - an automatic shield per plugin, instead of hand-written rules per vulnerability;
  - blocking at once for critical and high vulnerabilities reachable without logging in, and only recording medium ones.

  Step 8 of the plan agreed on 2026-11-29.
- **Scope:** Draco Insomnis for WordPress, standalone and bundled in OPNV WP.
- **Builds on:** «Known vulnerabilities» (Integrity). It already knows, for every installed plugin:
  - which known vulnerabilities its version has, and their level;
  - whether each one can be used without logging in;
  - the version that fixes it.

## Context

Between the day a plugin's vulnerability is published and the day the site is updated, the site is open. Attacks often start within hours of the publication.

Services that sell «virtual patches» (Patchstack, Wordfence Premium) write one exact rule per vulnerability: this action, this parameter. Draco does not have that data: the free sources say *what* is vulnerable, not *by which request*. Writing rules by hand would cover only the few that someone writes, and only late.

Most vulnerabilities that work without logging in reach the plugin through a few entry points that WordPress itself keeps:

- **AJAX actions** for visitors (`wp_ajax_nopriv_*`, through `admin-ajax.php`);
- **`admin-post.php`** actions for visitors (`admin_post_nopriv_*`);
- the plugin's **REST routes** (`/wp-json/…`);
- the plugin's **PHP files opened straight from the web** (`/wp-content/plugins/<plugin>/…php`).

WordPress knows which plugin each callback belongs to (its file is in the plugin's folder).

## Decision

### Which plugins get the shield

A plugin is **shielded** when all of these hold:

- it is active;
- the last «Known vulnerabilities» check found a vulnerability in its installed version that can be used **without logging in**;
- that check has not been made out of date since: when the plugin is updated to a fixed version or switched off, the shield goes at once, without waiting for the next check.

The mode follows the worst such vulnerability:

| Level | Mode |
|---|---|
| Critical or high | **Block** |
| Medium | **Record** (the request goes on, the record notes it) |
| Low | No shield |

The site owner can change the mode of any plugin to block, record, or off. A change stays until the plugin is updated.

### What the shield does

It only applies to visitors who are not logged in. Logged-in users and the addresses Draco never blocks (Anti-bot shield) go through.

- **AJAX and `admin-post.php`:** a visitor's action whose callbacks are all in the shielded plugin's folder is refused before WordPress runs it.
- **REST:** a request to a route whose callback is in the plugin's folder is refused with a 403, before the callback runs.
- **PHP files opened directly** (block mode only): Draco writes a small `.htaccess` in the plugin's folder that refuses `.php` files. It then checks, with one request, that the server obeys; if it does not, the file is taken away again and the card says so.
  - This works on Apache and LiteSpeed; nginx does not read `.htaccess`.
  - It also stops logged-in users from opening those files directly, which ordinary use does not need.
  - Updating the plugin replaces the folder, so the file goes with it.
- **The refusal:** the same 403 page as the firewall, without saying why, with the review form.
- **The record:**
  - each stopped or recorded request: `vpatch:<plugin>`, with the entry point (`ajax`, `post`, `rest`) and the vulnerability's CVE;
  - each change of mode or lift: `vpatch:on` and `vpatch:off`.

### Where it is seen

- **Integrity → Known vulnerabilities:** each shielded plugin shows its mode and when it was set, with a choice to block, record or switch off. A switch turns the whole shield off.
- **E-mail:** when a plugin starts being blocked, the administrators get one e-mail (Integrity's alerts). It names the plugin, the vulnerability and the fixed version: the shield is a stopgap, the fix is the update.

### What it does not do

- It is **not a fix**. A vulnerability that needs no entry point of its own (a hook on every page, a shortcode, a file upload handled by another plugin) is not covered. The card says so, and the update stays the real fix.
- **No rules per vulnerability.** Exact rules could come later, if the owner wants them, for the most attacked ones.
- **Themes and WordPress itself** are not shielded. Themes rarely add visitor endpoints, and WordPress gets automatic security updates.

## Tests

- **Unit:**
  - choosing shielded plugins and their mode from findings: level, without logging in, active, updated, the owner's choice;
  - finding the plugin a callback belongs to: function, static method, object method, closure.
- **Integration:**
  - an AJAX visitor action and a REST route of a test plugin are refused in block mode and only recorded in record mode;
  - logged-in users and allowed addresses go through;
  - updating to the fixed version lifts the shield;
  - the `.htaccess` is written and removed.
- **End to end:** a real WordPress with a test plugin that has an AJAX action, a REST route and a PHP file, requested with curl as a visitor and as a logged-in user.

## Delivery

1. This ADR, the shield, the card and the tests.
2. Texts, translations, readme (FAQ «Does Draco patch vulnerable plugins?»), and a release with OPNV.
