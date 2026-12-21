# Draco Insomnis

*Ab insomni custodita dracone* — guarded by the dragon that never sleeps.

Security for WordPress without captchas: firewall, integrity checks, spam and fake sign-up blocking,
two-step login, SMTP and anti-copy. Also for other CMSs and web apps (see [Editions](#editions)).

Draco Insomnis brings together, in one plugin, the protections a WordPress site usually needs several
plugins for. Each part is switched on separately. The firewall starts in log-only mode and anti-copy has
one too, so you can see what they would stop before they stop anything.

- **Firewall**: stops requests shaped like attacks and the scanners looking for weak spots, and says what
  each attack was after.
- **Fake sign-ups**: spots bot registrations before the account exists, without captchas, and keeps
  evidence for abuse reports.
- **Forms and comments confirmed by e-mail**: spam never reaches you, because bots do not confirm.
- **Two-step login**: a stolen password alone is no longer enough.
- **Site mail (SMTP)**: login codes, forms and orders actually arrive.
- **Anti-copy**: makes it harder to copy the whole site in one go, without getting in the way of
  visitors or search engines.
- **Vigía**: checks core, plugin and theme files against WordPress.org, reads the home page as a
  visitor gets it to find ClickFix lures, finds code injected into posts, options and post meta and
  what the site shows to the web (.env, .git, copies, folder lists, user names, versions), warns when
  something comes back after you removed it, cleans up what it finds, scores the site's security posture
  and, if you want, which installed plugins have known vulnerabilities — shielding them from visitors
  until they are updated (docs/adr/0010).

Free software (GPLv2 or later), made by [Notorius Vision](https://notoriusvision.com): the open-source
security core of [OPNV Systems](https://opnv.systems) and OPNV SOLΞ. Install it from
[WordPress.org](https://wordpress.org/plugins/draco-insomnis/) (Plugins → Add New → "Draco Insomnis").

## Editions

The same rules in every edition, checked against the same shared test cases (`tests/vectors`).
Every package is in the [latest release](https://github.com/fermatacordis-create/draco-insomnis/releases/latest),
with signed checksums, build provenance and an SBOM (see [SECURITY.md](SECURITY.md)).

| Platform | Package | More |
| --- | --- | --- |
| WordPress 6.5+ | plugin on [WordPress.org](https://wordpress.org/plugins/draco-insomnis/), or `.zip` | everything below |
| PrestaShop 8–9, Drupal 10.3–11, Joomla 5–6, Moodle 4.5–5.x | module or plugin (`.zip`) | anti-bot shield, firewall, anti-copy |
| Magento 2.4 and Mage-OS | Composer package | [Magento and Mage-OS](#magento-and-mage-os) |
| Laravel 11–13 | Composer package | [Laravel](#laravel) |
| Any PHP site on Linux (MediaWiki, TYPO3, phpBB, Nextcloud…) | `.deb`, `.rpm`, `.tar.gz`, Docker image | [Server edition](#server-edition) |
| Node.js (Express, Koa, Strapi, Directus) and Cloudflare Workers | npm package | [JavaScript](#javascript) |
| Python (FastAPI, Starlette, Flask, Django) | PyPI package | [Python](#python) |
| Go: Caddy, Traefik, net/http | Go module | [Go](#go-caddy-traefik-and-nethttp) |
| Ruby (Rails, Sinatra, Hanami, Roda) | gem | [Ruby](#ruby) |
| .NET (ASP.NET Core) | NuGet package | [.NET](#net-aspnet-core) |
| Java and Kotlin (Spring Boot, Tomcat, Jetty, Ktor) | two jars | [Java and Kotlin](#java-and-kotlin-spring-boot-servlet-containers-and-ktor) |
| Rust (axum, actix-web) | crate | [Rust](#rust-axum-and-actix-web) |
| Static sites (.htaccess, nginx, Netlify, Vercel, Cloudflare) | rules generator (one HTML page) | [Static sites](#static-sites) |

## WordPress and the PHP CMSs

On WordPress it installs from [WordPress.org](https://wordpress.org/plugins/draco-insomnis/)
(Plugins → Add New → "Draco Insomnis"), tested up to WordPress 7.2 and PHP 8.6. It has:

- **Anti-bot shield** — stops fake sign-ups without captchas: scores every public registration, feeds
  bots a fake success and keeps evidence for abuse reports.
- **Site mail (SMTP)** — sends the site's mail through a real mailbox, only after a successful test,
  with the password encrypted.
- **Forms and sign-ups** — holds contact messages, comments and new accounts until the sender
  confirms from their e-mail, and checks their links against PhishTank and TweetFeed (optional; URLhaus
  too in the standalone plugin, with your own abuse.ch key). TweetFeed is not verified, so its hits only
  hold a comment for moderation and add a warning to a message (`docs/adr/0007-link-feeds-common-interface.md`).
- **Two-step login** — a 6-digit code by e-mail after the right password (can be sent again after 30 s),
  optional administrator co-sign (another administrator's password, or a one-time link to recovery
  e-mails 2 and 3; session always of A), trusted devices (code only — never co-sign; the co-sign has its own option, once every 7 days per
  device, docs/adr/0020), and up to three
  recovery e-mails. Each person can also use an authenticator app (TOTP, QR drawn in the browser, secret
  encrypted) with ten one-time backup codes; the e-mail code stays as the way back (docs/adr/0003).
  And passkeys (Users → Passkeys): first as the second step, and «Log in with a passkey» without a
  password when the passkey checks the person; checked on the server with no library, only the public
  key is kept (docs/adr/0009). A person can choose «Log in only with my passkey»: then the password,
  even with the code by e-mail or the app, is not enough. Identity stays on WordPress; see `docs/identity/`.
  Who must use it: administrators, everyone who can edit content, or every user. An optional switch
  lets everyone else turn it on for themselves with a passkey or the app; with WooCommerce they do it
  from a card in My account → Account details.
- **Strict mode** (off by default) — Draco's settings can be seen but not changed, Draco cannot be
  deactivated or deleted from the dashboard, and other people's passkeys and login app cannot be removed,
  until an approved administrator uploads a one-time unlock file next to wp-config.php; the settings then
  stay open for 15 minutes, for that person in that session. Its screen explains what it does; every
  switch on, switch off and unlock is e-mailed (`docs/adr/0019-strict-mode.md`).
- **Anti-copy** — closes the bulk JSON door (/wp-json/wp/v2/) to anonymous visitors with an allow
  list, and limits pages per minute per address and network; verified search engines are never limited.
  Its log says the kind of route asked for (content, search, user accounts), the answer the visitor
  got and the whole browser string.
- **Firewall** — precise attack signatures and scanner probes, a log that says what each attack was after and names well-known ones (PHPUnit CVE-2017-9841, PHP-CGI, SPIP), log-only mode first, hidden user list,
  login limits, no XML-RPC multicall. Files that must never be public are always refused: .env, .git,
  phpMyAdmin, logs such as `error_log`, and backup or editor copies; `update.php` never is. The
  plugin sees only requests that reach WordPress: files that run without it, such as
  `wp-admin/install.php`, are refused by the [server edition](#server-edition) and the
  [rules generator](#static-sites), which act in front of PHP. Optional, off by default: **hide
  versions** (generator tags out, and `?ver=` of styles and scripts turned into a code that still
  changes on every update), **security.txt** (`/.well-known/security.txt`, RFC 9116, with the
  contact you choose) and **early protection**: the signatures and the block list run through PHP's
  `auto_prepend_file` (a section in `.htaccess` on Apache with mod_php and LiteSpeed, or in `.user.ini`
  on PHP-FPM) before WordPress and its plugins load, so they also cover PHP files that run without
  WordPress. Draco checks with a signed request that PHP loads it, undoes the change by itself
  otherwise, and leaves another `auto_prepend_file` (Wordfence and others) alone. The guard is
  `src/Core/EarlyRun.php`, called by `draco-insomnis-early.php` in the site's root; its settings
  are a PHP file in `uploads/draco-insomnis/`.
- **Vigía** (formerly Guardia; its screen was called Integrity) — WordPress core files against the official checksums from WordPress.org,
  every installed theme against its release ZIP (themes not on WordPress.org watched for changes, and
  can be marked as trusted), the home page and newest post read as a Windows computer, a Mac and a phone
  get them (new script sites and the marks of ClickFix, also in the scripts they load), the third-party
  sites the pages load from (with an optional report-only content policy whose browser reports go to the
  site itself), the state of ClamAV, an e-mail at once when an account becomes an administrator,
  plus administrators, plugins, must-use plugins, drop-ins, configuration files, PHP in uploads and
  scheduled tasks without code. A baseline first, reviewed once; then only what is new, changes or comes
  back after being removed (each return raises the level). Twice a day by itself, in slices of a few
  seconds, with an optional e-mail. Optional known-vulnerability check of installed plugins, themes and
  WordPress (Wordfence Intelligence through OPNV, matched on the site, WPVulnerability, or both). What it
  finds can be contained: block access in `.htaccess` (checked by a request to a probe, never to the file),
  quarantine outside the web root, put back, replace a modified core file with the official copy, or delete
  for good after downloading a ZIP copy (with the e-mail code when Draco's MFA applies). Optional automatic
  block of known web shells, off by default. Clean-up after an intrusion: plugin files against the
  WordPress.org checksums (replace a modified one with the official copy), code injected into posts,
  widgets, options and post meta removed fragment by fragment with the previous text kept, administrator rights removed and given
  back, plugins deactivated without their own code, tasks unscheduled — all undoable; a record sealed by a
  SHA-256 chain, and an optional second administrator for what cannot be undone. See
  `docs/adr/0001-guardia-p1-and-link-feeds.md`, `docs/adr/0002-guardia-p2-containment.md` and
  `docs/adr/0004-guardia-p3-clean-up.md`. What the site shows to the web is asked from the site itself
  (`.env`, `.git`, copies, folder lists, user names, versions) and each finding has a checked, undoable
  «Fix»: a rule in Draco's `.htaccess` section, `Options -Indexes`, hide user names, hide versions
  (`docs/adr/0005-guardia-exposure-and-fix.md`). A security posture score sums it all up — from 100 down,
  only subtraction, each cause with its points and where to fix it, capped at D while a critical problem is
  open, no grade before Vigía's baseline (`docs/adr/0006-security-posture-score.md`). Quantum readiness,
  read only: once a day one TLS connection from PHP to the site's own address records the TLS version,
  the certificate chain, key and expiry, scored over what could be observed (post-quantum key agreement
  is Unknown from PHP and left out), with a history and warnings for RSA 2048, TLS 1.2 or older and a
  certificate expiring in under 14 days; it changes no TLS setting and is not part of the posture score
  (`docs/adr/0015-post-quantum-readiness.md`).
- **Overview** — every module at a glance, a checklist, and whether the site's PHP version still gets
  security updates.

Also for **PrestaShop** 8 and 9 (module `dracoinsomnis`), **Drupal** 10.3 and 11 (module
`draco_insomnis`), **Joomla** 5 and 6 (plugin `plg_system_dracoinsomnis`) and **Moodle** 4.5 to 5.x
(plugin `local_dracoinsomnis`): the anti-bot shield on sign-ups, the firewall and the anti-copy pace
limit. Site mail: Drupal has no SMTP of its own, so its module adds one (tab «Site mail»: a real
mailbox, the password encrypted with the site's hash salt, switched on only after a test that went
through, the previous mail system back when it is switched off or the module removed). PrestaShop,
Joomla and Moodle keep their own SMTP settings; Draco says whether they are likely to reach an inbox
(PHP's `mail()`, no encryption, mail switched off), sends a test through them and lists what it sent
itself. PHP in the media folders never runs from the web: PrestaShop (`img/`, `upload/`) and Joomla
(`images/`, `files/`) get the same `.htaccess` section as WordPress, checked with harmless probes and
undone by itself when the server does not obey; Drupal core already writes its own rule in
`sites/*/files`, so Draco only checks it (status report, and a button in the settings); Moodle keeps
its files outside the web folder. A new administrator is e-mailed at once (who did it, from where), also
when the account is written straight into the database: Draco keeps the list and compares it when
the CMS saves a user and every 10 minutes. Two-step login stays WordPress-only. And for
**Laravel** 11 to 13 apps, as a Composer package (`notoriusvision/draco-insomnis-laravel`), and for
**Magento** 2.4 and **Mage-OS** shops (module `DracoInsomnis_Magento`). Every
package is built from the same `src/Core`, so an improvement there reaches all of them with the next
build.

## Layout

- `src/Core/Smtp.php` — a small SMTP client (STARTTLS required when chosen, AUTH PLAIN/LOGIN, never a
  password without encryption to another host) for the editions without a mailer of their own (Drupal,
  server). `src/Core/MailCheck.php` reads a CMS's own mail setting and keeps the short log of Draco's
  messages.
- `src/Core/AdminWatch.php` — the administrators' list kept and compared, for the new-administrator
  e-mail of the editions without WordPress (`Guardia/AdminAlert`).
- `src/Guardia/UploadsWatch.php` — every hour, only the names of the PHP files in uploads: one that the last
  scan did not see starts the scan at once (it reports, e-mails and blocks as always; nothing is moved).
- `src/Guardia/Changes.php` — the sealed record of what changed the code or gave a privileged role: who, how it
  ran, the confirmation behind it and a digest of what it left (`Digest.php`).
- `src/Guardia/Origin.php` — whether a change Vigía finds was confirmed, official, automatic, done by a person who was
  not asked, or «changed without confirmation»: the pure part, unit-tested. `Origins.php` feeds it with the record and
  the disk, writes the answer in Vigía's sealed record and keeps «It was me»
  (`docs/adr/0024-unconfirmed-changes.md`, steps 1 and 2).
- `src/Guardia/Pqc.php` — quantum readiness, the pure part (score, warnings, daily history; unit-tested);
  `PqcCheck.php` makes the daily TLS connection to the site's own address and mails new warnings, and
  `PqcCard.php` is its read-only card in Vigía (`docs/adr/0015-post-quantum-readiness.md`).
- `src/Core/UploadsLock.php` — the `.htaccess` section that keeps PHP from running in a media folder,
  its probes and its undo, for the editions without WordPress's own (`Guardia/UploadsGuard`).
- `src/Core/` — plain PHP, no CMS. The building blocks: scoring (`BotScore`), network lists
  (`NetList`), the signed page stamp (`FormStamp`), firewall signatures (`WafRules`) and crawler
  names (`Crawler`). The engines every CMS shares: `Shield` (judging sign-ups, evidence, automatic
  blocks), `Firewall` and `Pace` (anti-copy), which only talk to the CMS through two small interfaces,
  `Host` and `EventStore`. `tests/unit/MemoryHost.php` is the reference of how an adapter must behave.
- `src/WpHost.php` — the WordPress adapter for the engines.
- `cms/prestashop/dracoinsomnis/` — the PrestaShop module: `PsHost` (adapter), `Store` (its own
  tables, also used for counters), `Front` (hooks), `Settings` and `Admin` (the configuration page).
- `cms/drupal/draco_insomnis/` — the Drupal module: `DrupalHost` (adapter), `Store`, `Guard`, a
  middleware that checks anonymous requests before the page cache, a subscriber for requests with a
  session (after authentication, so users with "Bypass the Draco Insomnis firewall" are left alone),
  the shield on `user_register_form`, and the settings form with the evidence and the block list.
- `cms/joomla/plg_system_dracoinsomnis/` — the Joomla system plugin: `JoomlaHost` (adapter; settings
  are the plugin's parameters, the secret derives from the site's own), `Store`, and the plugin class:
  firewall and pace on `onAfterInitialise`, the shield on `onAfterRoute` (before com_users creates
  the account) and `onAfterRender` (fields into `member-registration`), CSV and unblock via `com_ajax`.
- `cms/moodle/local_dracoinsomnis/` — the Moodle local plugin: `moodle_host` (adapter), `store`,
  firewall and pace on the `\core\hook\after_config` hook (only page loads count: AJAX, web services
  and files do not), the shield through `extend_signup_form` / `validate_extend_signup_form`, admin
  settings plus an evidence page, a daily cleanup task and the privacy metadata.
- `src/Firewall/` — `Waf` (inspection, user list, login limit, XML-RPC) and `Admin`.
- `src/Shield/` — the WordPress side: `Guard` (hooks into the sign-up forms), `Store` (attempts and
  blocks) and `Admin` (the settings screen and the evidence download).
- `src/Mail/` — SMTP: `Settings` (one connection, encrypted password via `Crypto`), `Transport`
  (configures WordPress's PHPMailer), `Log` and `Admin`.
- `src/Gate/` — confirmation by e-mail: `MailHold` (form mail), `CommentHold`, `RegistrationHold`,
  `Verify` (the confirm page), `Store`, `Mailer` and `Admin`. HTML mail lives in `src/Mail/Template.php`.
- `src/Login/` — two-step login: `Mfa` (the flow and the code page), `Challenge`, `TrustedDevice`,
  `Recovery` (the second mailbox), `Totp` and `BackupCodes` (pure), `AppFactor` and `AppScreen` (the
  login app), `Passkeys`, `PasskeyScreen` and `PasskeyLogin` (passkeys, on `src/Core/WebAuthn.php`,
  `CoseKey.php` and `Cbor.php`) and `Admin`. The QR library is in `assets/lib/qrcode-generator/` (MIT, pinned by a test).
- `src/Admin/Brand.php` — the menu and the header shown on the plugin's own screens.

## Building the ZIP

```
bin/build-zip.sh          # writes dist/draco-insomnis-wordpress-<version>.zip
```

The ZIP holds only what WordPress needs (no tests, Markdown files or tooling). It passes
[Plugin Check](https://wordpress.org/plugins/plugin-check/) with no errors or warnings.

```
bin/build-prestashop.sh   # writes dist/dracoinsomnis-prestashop-<version>.zip
```

The PrestaShop ZIP carries its own copy of `src/Core`, with the `_PS_VERSION_` guard PrestaShop asks
for in every PHP file, and an `index.php` in every folder. Install it from **Modules → Upload a
module**; every part starts off. Spanish translation included (`translations/es-ES`).

```
bin/build-drupal.sh       # writes dist/draco_insomnis-drupal-<version>.zip
```

The Drupal archive carries its own copy of `src/Core` in `lib/Core`. Unpack it in
`modules/custom/` and enable it (`drush en draco_insomnis`); every part starts off. Settings live in
**Configuration → System → Draco Insomnis**. Emergency exit: `$settings['draco_waf_off'] = TRUE;` in
`settings.php`.

```
bin/build-joomla.sh       # writes dist/plg_system_dracoinsomnis-joomla-<version>.zip
```

Install it from **System → Install → Extensions**, then enable **System - Draco Insomnis**; every
part starts off. English and Spanish included. Emergency exit: `define('DRACO_WAF_OFF', true);` in
`defines.php` at the site root.

```
bin/build-moodle.sh       # writes dist/local_dracoinsomnis-moodle-<version>.zip
```

Install it from **Site administration → Plugins → Install plugins** (or unpack it in `local/`
and run the upgrade); every part starts off. Settings: **Site administration → Plugins → Local
plugins → Draco Insomnis**. Moodle plugins ship English only; other languages come through Moodle's
language packs (AMOS) once the plugin is in the Moodle plugins directory. Emergency exit:
`define('DRACO_WAF_OFF', true);` in `config.php`.

## Magento and Mage-OS

`cms/magento` is the module `DracoInsomnis_Magento` for Magento Open Source and Adobe Commerce 2.4
and Mage-OS (`core/` is a link to `src/Core`, copied into the ZIP by `bin/build-magento.sh`). Install
it by hand (the contents of the ZIP's folder go to `app/code/DracoInsomnis/Magento`) or with Composer
from the release ZIP:

```
composer config repositories.draco '{"type": "artifact", "url": "path/to/folder-with-the-zip"}'
composer require notoriusvision/draco-insomnis-magento
bin/magento module:enable DracoInsomnis_Magento && bin/magento setup:upgrade
```

- Settings: **Stores → Configuration → Advanced → Draco Insomnis**. Every part starts off.
- **Firewall, country filter and pace limit**: the outermost plugin on the front controller, so they
  run before the built-in full page cache answers, for the storefront, the REST API and GraphQL
  (JSON bodies are inspected too). The admin panel is never inspected, and the addresses
  administrators log in from are never blocked or limited. Only HTML page loads by visitors who are
  not logged in count towards the pace limit. A cache in front (Varnish, a CDN) answers cached pages
  before Magento, so those never reach Draco. Emergency exit: `'draco_waf_off' => true` in
  `app/etc/env.php`.
- **Sign-up shield** on **Create an Account**: the trap and the page stamp go into the form (that
  page is no longer kept in the full page cache); a bot gets "The registration could not be
  completed." and no account.
- **Password rules** on every customer password: sign-up, account page, reset link, REST and GraphQL.
- **Security headers**, never replacing one the shop already sends.
- **bin/magento**: `draco:status`, `draco:evidence <ip>` (CSV for an abuse report), `draco:block`
  (`--unblock=<id>`), `draco:reviews` (requests from the block page), `draco:test` and
  `draco:cleanup` (cron runs it daily and refreshes the country list monthly).
- Shop code can change the engines' values through the `draco_insomnis_filter` event.
- Languages: `i18n/<locale>.csv` for 27 of the 29 languages, under every Magento locale of each one
  (Magento has no Tamil or Urdu locale), generated by `bin/i18n-build.php write`. Amharic and Uzbek
  are included from `i18n/am.json` and `i18n/uz.json`.

## Laravel

`cms/laravel` is a Composer package (Laravel 11, 12 and 13; `core/` is a link to `src/Core`, copied
into the ZIP by `bin/build-laravel.sh`). Install it from the release ZIP with an artifact repository:

```
composer config repositories.draco '{"type": "artifact", "url": "path/to/folder-with-the-zip"}'
composer require notoriusvision/draco-insomnis-laravel
php artisan migrate                       # draco_events and draco_blocks
php artisan vendor:publish --tag=draco-config   # optional: config/draco.php
```

- **Firewall and pace limit** switch on from `.env` (`DRACO_WAF_MODE=log`, then `block`;
  `DRACO_PACE_MODE`). A global middleware checks requests without a session before routing, so
  probes for paths like `/.env` are seen too; the same middleware at the end of the `web` and `api`
  groups checks requests with a session once the user is known. Users who pass the Gate ability in
  `DRACO_BYPASS_ABILITY` are never inspected and their addresses are never blocked. Only HTML page
  loads count towards the pace limit, never JSON API calls. `/up` is excepted (`except` in the config).
- **Sign-up shield** (`DRACO_SHIELD=true`): add `->middleware('draco.signup')` to the registration
  route and `@dracoFields` inside its form. A bot gets an ordinary validation error on the e-mail
  field (422 for JSON clients) and no account.
- **Artisan**: `draco:status`, `draco:evidence <ip>` (CSV for an abuse report), `draco:block <ip|email>`
  / `draco:block --unblock=<id>`, and `draco:cleanup` (scheduled daily by the package).
- **Uploads through ClamAV** (`DRACO_CLAM_MODE=log`, then `block`; `DRACO_CLAM_SOCKET` if clamd is
  not at a usual place): every uploaded file goes to clamd before the app sees it, also those of users
  with the bypass ability. If clamd does not answer, uploads go through (`docs/adr/0008-clamav-uploads-and-scan.md`).
- **Passkeys** (`DRACO_PASSKEYS=true`, `docs/adr/0009-passkeys.md`). The app keeps its own login and
  settings pages; Draco gives the rest, checked on the server with no library:
  - `php artisan migrate` adds `draco_passkeys` (public keys only) and `draco_passkey_handles`.
  - Routes under `/draco/passkeys`, for `register`, `login` and `confirm` (each with its `/options`), and
    the list, rename and remove (removing asks for the password). Failures are limited per address.
  - `@dracoPasskeys` prints the script (no build step). Buttons work by themselves:
    `<button data-draco-passkey="register">` (with `#draco-passkey-name`),
    `<button data-draco-passkey="login">` on the login page, and `#draco-passkey-message` for errors.
    `window.DracoPasskeys` has the same calls for your own JavaScript.
  - **Logging in without a password** calls Laravel's own `login()` (the `Login` event fires) and needs
    the passkey to check the person. `DRACO_PASSKEY_LOGIN=false` switches it off.
  - **The second step**: put `'draco.passkey'` on routes. A user who has a passkey confirms it once per
    session on a small page, `/draco/passkeys/confirm` (or your own page, `confirm_url`).
    `'draco.passkey:600'` asks again before something sensitive after 10 minutes.
  - `APP_URL` gives the site name passkeys are bound to (`DRACO_PASSKEY_RP_ID` and
    `DRACO_PASSKEY_ORIGINS` when it is not the address people use). HTTPS is needed, except on localhost.
- Counters live in the app's cache store (`DRACO_CACHE_STORE`; Redis or database with several servers).
- English and Spanish messages. Emergency exit: `DRACO_WAF_OFF=true`.

## Server edition

`server/` is **Draco Insomnis Server**: the same engines loaded before every PHP script on a
Linux server (`auto_prepend_file`), so any PHP site gets the firewall, block list, country filter,
pace limit, security headers and review requests without a plugin — MediaWiki, TYPO3, Magento,
phpBB, Nextcloud or custom code. `bin/build-server.sh` makes the `.deb` (Debian, Ubuntu) and a
`.tar.gz` with `install.sh` for other Linux; `tests/e2e/server.sh` runs against nginx + PHP-FPM and
Apache + mod_php in CI. `draco audit https://your-site --mine` asks your own site, from outside, for
those files and says what each answer means (protected, absent, EXPOSED, RAN, review). A firewall may
take it for an attack and block your address: sign in to the site from the same connection first; if
it happens anyway, the audit stops and says BLOCKED.

- **ClamAV:** where the server runs clamd, `draco set clam_mode log` (then `block`) sends every uploaded
  file to ClamAV before the site sees it, and `draco scan <folder>` checks a folder without moving
  anything. `tests/e2e/clam.sh` runs it against a real clamd in CI.
- **WordPress on such a server:** the plugin does the same with `define('DRACO_CLAM_MODE', 'log');` in
  `wp-config.php`.
- **Shared hosting:** there is no clamd, so nothing changes (`docs/adr/0008-clamav-uploads-and-scan.md`).
- **Web set-up, no terminal:** the owner of a site uploads `wizardsetupdraco-<random>.php` by FTP and
  opens it with HTTPS, chooses the site's settings and gives three e-mail addresses, which receive the
  key `draco-llave.php`. «Save and close» writes the site's section of `draco.ini` through a root timer
  and deletes the set-up file; changing something later needs the key. The uploaded file is only a
  signed ticket that Draco's guard answers for (`docs/adr/0014-server-web-setup.md`).

See [server/README.md](server/README.md).

## JavaScript

`js/` is the firewall, block list, country filter, anti-copy pace and security headers for
**Node.js** and **Cloudflare Workers**: TypeScript with no dependencies. It has middleware for
Express (also Directus) and Koa (also Strapi), plus a wrapper for Workers. The firewall signatures are
a port of `src/Core/WafRules.php`, and both languages run the same cases from
`tests/vectors/waf.json`, so a rule changed in one and not in the other fails CI. `bin/build-js.sh`
makes the npm tarball. CI also runs it on Node.js 20 with real Express 5 and Koa. See
[js/README.md](js/README.md).

## Python

`python/` is the same engine for **Python** 3.9 and newer, with no dependencies: an ASGI middleware
(FastAPI, Starlette, Django ASGI) and a WSGI one (Flask, Django). It has the firewall, block list,
country filter (`GeoFile`), anti-copy pace, security headers, review requests and the CrowdSec
bridge. Where the server runs clamd, `clam={"mode": "block"}` sends uploaded files to ClamAV before
the app sees them, and `python -m draco_insomnis.clam scan <folder>` checks a folder without moving
anything (`docs/adr/0008-clamav-uploads-and-scan.md`). It runs the same shared cases as PHP and
JavaScript (`tests/vectors/waf.json`, `review.json`), and CI runs the built wheel inside real
FastAPI, Flask and Django, and against a real clamd.
`bin/build-python.sh` makes the wheel and the source archive. See [python/README.md](python/README.md).

**Draco Agent** (since 0.4.0, `docs/adr/0013-host-antivirus-agent.md`) is the Python edition's antivirus for Linux hosts with root, run
by systemd (`python -m draco_insomnis.agent run`).
- **Files:** an incremental inventory over clamd, so a second pass only scans what changed; a priority queue;
  quarantine with restore; a sealed record.
- **Real time:** fanotify, with inotify as the fallback.
- **Without a signature:** a risk score, and behaviour rules that only alert.
- **Access:** a local API on a unix socket with a token; a read-only summary file for a dashboard.
- **OPNV Hub:** an optional summary, off by default.

Automatic quarantine is off by default.

## Ruby

`ruby/` is the same engine for **Ruby** 3.1 and newer, with no dependencies, as Rack middleware:
Rails, Sinatra, Hanami and Roda. It has the firewall, block list, country filter, anti-copy pace,
security headers, review requests and the CrowdSec bridge, runs the shared vectors, and CI runs the
built gem inside real Rails and Sinatra on Puma. `bin/build-ruby.sh` makes the gem. See
[ruby/README.md](ruby/README.md).

## .NET: ASP.NET Core

`dotnet/` is the same engine for **.NET** 8 and newer, with no dependencies beyond ASP.NET Core, as
middleware: `builder.Services.AddDracoInsomnis(...)` and `app.UseDracoInsomnis()` for minimal APIs, MVC,
Razor Pages and Blazor Server, with the options bound from `appsettings.json`. It has the firewall,
block list, country filter, anti-copy pace, security headers, review requests and the CrowdSec bridge,
runs the shared vectors (with PHP's byte-wise ASCII classes), and CI runs the built package inside real
Kestrel apps. `bin/build-dotnet.sh` makes the `.nupkg`. See [dotnet/README.md](dotnet/README.md).

## Java and Kotlin: Spring Boot, Servlet containers and Ktor

`java/` is the same engine for the **JVM** (Java 17 and newer), with no dependencies: a Jakarta Servlet 6
filter for Spring Boot 3 and 4 (Spring MVC), Tomcat 10.1+, Jetty 12, Undertow and any Jakarta EE 10
server, with the options bound from `application.properties` or a `web.xml`; and a **Ktor 3** plugin
for Kotlin. It has the firewall, block list, country filter, anti-copy pace, security headers, review
requests and the CrowdSec bridge, runs the shared vectors (with PHP's byte-wise ASCII classes), and CI
runs the built jars inside real Spring Boot (Tomcat) and Ktor (Netty) apps. `bin/build-java.sh` makes
the two jars. See [java/README.md](java/README.md).

## Rust: axum and actix-web

`rust/` is the same engine in **Rust**, as a tower Layer for axum (and any tower or hyper stack) and
as actix-web middleware. It has the firewall, block list, country filter, anti-copy pace, security
headers, review requests and the CrowdSec bridge, runs the shared vectors (byte-wise with ASCII
classes, like PHP), and CI runs the packaged crate inside real axum and actix-web servers.
`bin/build-rust.sh` makes the `.crate`. See [rust/README.md](rust/README.md).

## Go: Caddy, Traefik and net/http

`go/draco` is the same engine in **Go**, standard library only, and `go/caddy` the Caddy module. With
them Draco runs in the proxy in front of an app in **any language**: as a Caddy directive
(`draco_insomnis`, built with `xcaddy`), as a Traefik v3 plugin (run by Yaegi), or as `net/http`
middleware. It has the firewall, block list, country filter, anti-copy pace, security headers,
review requests and the CrowdSec bridge, runs the shared vectors, and CI runs it inside a real Caddy
and a real Traefik in front of an app. Releases tag the modules `go/draco/vX.Y.Z` and
`go/caddy/vX.Y.Z`. See [go/README.md](go/README.md).

## Static sites

Plain HTML has no code on the server to run Draco, so `static/` is a **generator**: one HTML page
(`draco-insomnis-static-X.Y.Z.html` in every release, made by `bin/build-static.sh`) that you open in
a browser. You choose where the site lives and what to switch on, and it writes the file for that
place: `.htaccess` (Apache and LiteSpeed, most shared hosting), an nginx include, Netlify `_headers`,
`vercel.json`, or a Cloudflare Worker project that puts the whole of Draco in front of the HTML.
Nothing is sent anywhere and nothing of Draco stays on the server.

On a static site there is no database to inject into, so the generator does not pretend to block SQL
injection. It refuses files that should never be public (`.git`, `.env`, backups uploaded by
mistake) and known scanners, adds security headers and a Content-Security-Policy (report-only first),
and — with the Worker — the anti-copy pace limit and review requests. The patterns are those of
`js/src/core/waf.ts` (a test checks they stay equal). CI serves a site that really holds those files
with the generated `.htaccess` on Apache 2.4 and the generated include on nginx: every probe and
scanner of `tests/vectors/waf.json` gets 403, ordinary pages 200. It also runs the page in Chromium.
Netlify and Vercel cannot refuse requests by pattern, so there it only sets headers.

## Releasing

Every release carries one package per platform with the same version, built from the same commit
(the Laravel package takes the version at build time):

```
bin/set-version.sh 0.2.0     # WordPress header, constant and Stable tag; PrestaShop, Drupal, Joomla, Moodle
# add "= 0.2.0 =" to the changelog in readme.txt, open a PR, wait for a green CI, merge
git tag v0.2.0 && git push origin v0.2.0
```

The tag starts [Release](.github/workflows/release.yml): it refuses to go on unless the tag and the
five versions agree (`bin/versions.sh --check`), runs the unit tests, builds the five ZIPs
(`bin/build-all.sh`) and publishes one GitHub release with them, their SHA-256 sums and the changelog
entry of that version.

## Tests

Every push and pull request runs [CI](.github/workflows/ci.yml): PHP syntax on 8.0–8.4, unit tests,
integration and HTTP tests on the latest WordPress and on 6.5 (the oldest supported), Plugin Check,
and a check that the ZIP holds no development files and matches the tag.

```
composer install
vendor/bin/phpunit                       # unit: tests/unit, plain PHP, no WordPress
```

Integration tests run inside a real, **throwaway** WordPress with the plugin installed from its ZIP.
`bin/ci-wp-setup.sh` creates it and wipes the database you give it, so never point it at a real site:

```
DB_HOST=127.0.0.1 DB_NAME=wp_test DB_USER=root DB_PASS=root bin/ci-wp-setup.sh
vendor/bin/phpunit -c phpunit-integration.xml.dist   # tests/integration: shield, gate, mail, login, firewall
php -S 127.0.0.1:8080 -t /tmp/wordpress tests/ci/router.php &
bin/ci-http-smoke.sh                     # 403 pages, confirmation link, sign-up form, login code over HTTP
```

## Hooks

| Hook | Type | What for |
| --- | --- | --- |
| `draco_insomnis_verdict` | filter | Change the shield's verdict: `($result, $endpoint, $fields, $ip)`; `$result` has `score`, `verdict` (`clean`, `doubtful`, `bot`) and `reasons`. |
| `draco_insomnis_hosting_nets` | filter | The list of data-centre networks (CIDR) that count as a weak bot sign. |
| `draco_insomnis_form_context` | filter | Name a form the gate does not recognise, so its mail waits for confirmation (`''` leaves it alone). |
| `draco_insomnis_form_held` | filter | `apply_filters('draco_insomnis_form_held', false)` from such a form, after its `wp_mail()`: `true` when the mail waits for the sender to confirm (a blocked sender gets `true` too), so the form can say "check your e-mail". |
| `draco_insomnis_form_released` | action | `($context, $headers, $id)`: the sender confirmed and the held mail was delivered. `$headers` are the mail's header lines, so the form can find its own record (for example by an `X-…` header it added). |
| `draco_insomnis_gate_mails_per_hour` | filter | How many confirmation e-mails the gate may send in an hour (default 20); past it, submissions are held without one. |
| `draco_insomnis_skip_user` | filter | Return `true` to let a new account through without confirming its e-mail. |
| `draco_insomnis_skip_comment` | filter | Return `true` to let a comment through without confirming its e-mail. |
| `draco_insomnis_mfa_required` | filter | `($required, $user)`: whether this user needs the login code. |
| `draco_insomnis_other_sender` | filter | Name of another plugin sending the site's mail (Draco then stands aside), or `''` when a plugin that bundles Draco hands its mail over. |
| `draco_insomnis_rest_allow` | filter | Route prefixes of /wp/v2/ that stay open to anonymous visitors when Anti-copy closes the content API. |
| `draco_insomnis_crawler_verified` | filter | `(null, $ip, $crawler)`: return `true`/`false` to decide a crawler check yourself (tests, a local list); `null` runs the DNS check. |
| `draco_insomnis_menu_parent` | filter | Only for a copy bundled inside another plugin (`DRACO_INSOMNIS_BUNDLED`): the menu slug Draco hangs from, as one entry. The standalone plugin ignores it and keeps its own menu. |
| `draco_insomnis_guardia_budget` | filter | Seconds of reading per request of Vigía's scheduled scan (default: half of `max_execution_time`, at most 20). |
| `draco_insomnis_pqc_pre_observe` | filter | `(null, $host)`: return an observation array to use instead of Vigía's daily TLS connection for quantum readiness (tests, or a host that measures its entry point itself); `null` connects as usual. |
| `draco_insomnis_mail_forgotten` | action | Fired when the SMTP connection is deleted; Draco switches the login code off here, since codes might not arrive. |

Functions for a form Draco does not build (both do nothing while the anti-bot shield is off):

- `draco_insomnis_form_fields(): string`: the hidden stamp and trap inputs, to print inside the form.
- `draco_insomnis_form_check(string $email = '', string $form = 'form'): bool`: on submission, `false` when the shield judges it a bot (the attempt is logged as `form_{$form}`). Answer a bot as if it had worked.

Check `function_exists('draco_insomnis_form_fields')` first: older versions do not have them.

`wp-config.php` switches for emergencies: `define('DRACO_MFA_OFF', true);`, `define('DRACO_COSIGN_OFF', true);`,
`define('DRACO_LOCK_OFF', true);`, `define('DRACO_WAF_OFF', true);` (it also stops early protection
from the next request, by deleting the guard's settings file), `define('DRACO_STEPUP_OFF', true);`
(no confirmation before code changes, docs/adr/0017) and `define('DRACO_STRICT_OFF', true);` (strict
mode off, docs/adr/0019-strict-mode.md). They switch protection off for
everyone; one approved administrator can get back in alone with a recovery file from the login page
(option `draco_recovery_file`, on by default; docs/adr/0018-recovery-file.md). Keys for the link lists:
`DRACO_PHISHTANK_KEY` (optional) and `DRACO_URLHAUS_KEY` (standalone plugin only).

## Translations

`languages/` holds `draco-insomnis.pot` (the template) and ready-made translations in WordPress's
`.l10n.php` format (WordPress 6.5+): Spanish (Spain and Latin America), Catalan, German, French,
Italian, Portuguese (Portugal and Brazil), Dutch, Polish, Russian, Turkish, Japanese, Simplified
Chinese, Korean, Arabic, Hindi, Indonesian, Vietnamese, Bengali, Urdu, Persian, Filipino, Thai,
Ukrainian, Swahili, Malay and Tamil (39 locales). Native-speaker corrections are welcome, especially for
the Asian, African and Middle Eastern languages.

A language pack from WordPress.org, where there is one, comes first; the plugin's own file fills the texts
that the pack does not have yet (`src/Languages.php`).

## Principles

- Defence only: nothing is ever sent to the attacker's machine.
- One weak sign never rejects a person.
- Nothing depends on the code being secret: field names and keys are unique to each site.

## Licence

Code: GPL-2.0-or-later, see `LICENSE`. Names and logo: see `TRADEMARKS.md`.
Report vulnerabilities as described in `SECURITY.md`.
