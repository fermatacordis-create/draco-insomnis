=== Draco Insomnis ===
Contributors: opnvsole
Tags: security, firewall, anti-spam, login, smtp
Requires at least: 6.5
Tested up to: 7.2
Requires PHP: 8.0
Stable tag: 0.2.5
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Security for WordPress without captchas: firewall, integrity checks, spam and fake sign-up blocking, two-step login, SMTP and anti-copy.

== Description ==

Draco Insomnis brings together, in one plugin, the protections a WordPress site usually needs several plugins for, each switched on separately. The firewall and anti-copy start in log-only mode, so you see what they would stop first.

* **Firewall**: stops requests shaped like attacks and the scanners looking for weak spots, and says what each attack was after.
* **Fake sign-ups**: spots bot registrations before the account exists, without captchas, and keeps evidence for abuse reports.
* **Forms and comments confirmed by e-mail**: spam never reaches you, because bots do not confirm.
* **Two-step login**: a stolen password alone is no longer enough.
* **Site mail (SMTP)**: login codes, forms and orders actually arrive.
* **Anti-copy**: makes it harder to copy the whole site in one go, without getting in the way of visitors or search engines.
* **Integrity**: checks core and plugin files against WordPress.org, finds injected code and what the site exposes, cleans up what it finds, and scores the site's security posture.

Free software, made by Notorius Vision: the open-source security core of OPNV. *Ab insomni custodita dracone.*

= Fake sign-ups =

Bots that create fake accounts usually post straight to the registration endpoint, ask for roles that do not exist, fill every field they see and come from rented servers. Draco Insomnis scores every public sign-up on those signs before the account exists.

* **No captcha.** People never solve puzzles. A hidden trap field and a signed page stamp do the work.
* **Bots are fooled, not warned.** A bot is told "registration complete" after a short, capped wait. No account is created.
* **Doubtful is not guilty.** One weak sign alone (a VPN, an odd username) never rejects a person.
* **Evidence for abuse reports.** Every suspicious attempt is kept for 90 days and can be downloaded per address as a CSV file to send to the network provider.
* **Automatic blocks.** Three bot attempts in a day block the address for a week. Administrators' recent addresses are never blocked.
* **Defence only.** Nothing is ever sent back to the attacker's machine.
* **Not security by obscurity.** Field names and the stamp key differ on every site.

Protects the registration forms of WordPress, WooCommerce and the RealHomes theme.

= Site mail (SMTP) =

Sends the mail of the site through a real mailbox instead of PHP mail(), so login codes, forms and orders actually arrive.

* **Test before it counts.** Nothing changes until a test message succeeds; changing any setting switches it off until you test again.
* **Encrypted password.** Stored with AES-256-GCM using a key from the site's own security keys.
* **Ready-made settings** for the usual hosts and mail services (Hostinger, IONOS, OVHcloud, Microsoft 365, Google, Brevo, Amazon SES…).
* **Deliverability checks.** Warns when the sender is not on the site's domain or when the domain's DMARC policy will reject PHP mail().
* **Sender that passes DMARC.** The mailbox becomes the visible sender; the original address goes to Reply-To.
* **Log of the last 50 messages** (never their content) and extra addresses for WordPress recovery and password-change alerts.

= Forms and sign-ups =

Holds every contact message, blog comment and new account until the sender confirms from their e-mail. Bots do not confirm, so their spam never reaches you.

* **Works with** Contact Form 7, WPForms, Elementor Pro, Divi and RealHomes forms, WordPress and WooCommerce registration, and blog comments.
* **Nothing is lost.** The message is kept exactly as the form built it, attachments included, and delivered when confirmed. Unconfirmed ones are erased after 48 hours.
* **Mail scanners cannot confirm.** Opening the link changes nothing; the person has to press a button.
* **New accounts stay closed** until confirmed: no login, password reset or welcome mail; unconfirmed ones are deleted after 48 hours unless they have content or orders. Accounts created while paying are never held.
* **Block from any row**, by e-mail or IP, for 7 to 90 days. A blocked sender sees the same answer, so they cannot tell.
* **Cannot be used to spam strangers**: the confirmation never carries what the visitor typed, and each address or IP gets few.
* **Malicious links** (optional): links in comments and contact forms are checked against PhishTank and TweetFeed, in copies kept on your server.

Needs working site mail: it only switches on when SMTP is set up.

= Two-step login =

After the right password, WordPress asks for a 6-digit code from an authenticator app or sent by e-mail. A stolen password alone is no longer enough.

* **For administrators by default**, or for everyone who can edit, or for every user.
* **The code is only sent after the right password**, expires in 10 minutes and allows 5 tries. Repeated failures block the address for 15 minutes.
* **Login app and backup codes** (per person): any authenticator app, set up from a QR code drawn on the page, plus ten one-time backup codes.
* **Trust this device for 7 days** (optional). Changing the password or e-mail of an account revokes its trusted devices.
* **Code did not arrive?** Send it again after 30 seconds, and check the spam folder.
* **Administrator co-sign** (optional): a second approval, by another administrator's password or a one-time link to recovery e-mails 2 and 3. Emergency exit: `define('DRACO_COSIGN_OFF', true);`.
* **No lock-outs from missing mail.** It only switches on with SMTP working and switches itself off if that connection is forgotten.
* **Recovery e-mails, like a phone's PUK.** Up to three confirmed mailboxes: the code can go there, "Lost your password?" accepts them, and changing one needs codes from both.
* **Emergency exit for the owner:** `define('DRACO_MFA_OFF', true);` in wp-config.php, which only someone with server access can use.

= Firewall =

Stops requests with the shape of an attack, and the scanners that look for weak spots.

* **Precise signatures, not word lists.** Database injection, reading server files, running code and scripts in links are matched by their shape, so ordinary messages with words like "select", "update" or "delete" go through.
* **Scanners and probes.** Tools such as sqlmap, WPScan or Nikto, and requests for .env, .git, wp-config backups, phpinfo or known web shells.
* **Files that must never be public.** phpMyAdmin, logs and backup or editor copies (.bak, .old, .swp). update.php is never refused; files that run without WordPress, such as install.php, must be refused in the web server.
* **Starts in log-only mode**, so you can see what it would stop before it stops anything.
* **Says what each attack was after**: backups, logs, server information pages, database tools, known exploits or back doors, with the name of well-known attacks (PHPUnit CVE-2017-9841, PHP-CGI, SPIP).
* **Automatic blocks**: five attacks in 10 minutes put the address on the block list for 7 days. Blocked addresses can still read the site, but not log in, post forms or use XML-RPC.
* **Hides the list of user names** from anonymous visitors (?author=1 and the users REST endpoint).
* **Limits failed logins** and always refuses XML-RPC system.multicall (hundreds of passwords in one call) and pingbacks.
* **Hide versions** (optional): pages stop saying which WordPress, theme and plugins they run; "?ver=" becomes a code that still changes on updates. Keep everything updated.
* **security.txt** (optional): publishes /.well-known/security.txt (RFC 9116) with your contact; its expiry date renews itself.
* **Never inspects people who can edit the site** and never blocks an address an administrator used recently. Emergency exit: `define('DRACO_WAF_OFF', true);` in wp-config.php.

The Overview screen shows every module at a glance, with a checklist of what matters most, and warns 90 days before the site's PHP version stops getting security updates.

= Anti-copy =

Makes it harder to copy the whole site in one go, without getting in the way of visitors or search engines.

* **Content API closed to anonymous visitors.** /wp-json/wp/v2/ lists every post, page and image as JSON; reads there need a login, except the routes you keep open. Pages stay public, and other APIs (forms, shop, embeds) are untouched.
* **Pace limit.** More pages per minute than a person reads, from one address or from one network, get "429 Too many requests" until the minute ends.
* **Search engines are verified, not trusted**: Google, Bing, Apple and Yandex pass a DNS check; a program that only borrows their name does not.
* **Log first.** Both parts have a log-only mode; the log says the kind of route, the answer and the browser.

= Integrity (Guardia) =

Shows what an intruder changed to stay, and what comes back after you removed it. Nothing changes by itself unless you switch on automatic block.

* **Core and plugin files against WordPress.org**: a modified core or plugin file, or PHP that WordPress or the plugin does not ship, is high from the first scan. Plugins not on WordPress.org are listed as not compared.
* **Also watched**: administrators, plugins, must-use plugins, drop-ins, wp-config.php, .htaccess, PHP in uploads and scheduled tasks without code.
* **Known vulnerabilities** (optional): Wordfence Intelligence (through OPNV), WPVulnerability or both.
* **Baseline first**, reviewed once; then only what is new, changes or comes back, each return raising the level. Scans twice a day and e-mails what is medium or worse (optional).
* **Clean up**: replace a modified file with the official copy, remove code injected into posts and widgets (the previous text is kept), remove an unknown administrator's rights, deactivate a plugin, unschedule a task. All undoable.
* **Seen from the web**: checks .env, .git, copies, folder lists, user names and versions from outside; each has an undoable fix.
* **Security posture**: a score from 100 down with its causes and where to fix each; an open critical problem keeps it at D.
* **Sealed record**: entries chained by SHA-256, so edits show. Optionally, what cannot be undone waits for another administrator.
* **Contain**: block, quarantine, put back, or delete for good after downloading a copy. Optional automatic block of known web shells.

== Installation ==

1. Install and activate the plugin.
2. Open **Draco Insomnis → Anti-bot shield** and tick **Protect sign-ups**.
3. Open **Draco Insomnis → Site mail (SMTP)**: connect your mailbox, send a test, then switch it on.
4. Open **Draco Insomnis → Forms and sign-ups** and tick **Verify contact forms and sign-ups**.
5. Open **Draco Insomnis → Two-step login** and tick **Ask for a code by e-mail after the password**.
6. Open **Draco Insomnis → Firewall**, switch it on in **Log only**, and move to **Block** after a few days.
7. Open **Draco Insomnis → Integrity**, take the baseline and review the list once.
8. If the site is behind Cloudflare or another proxy, the **Anti-bot shield** screen detects it and offers the right **Visitor address** setting with one button; check that "Your address as the plugin sees it" shows your real address.

== Screenshots ==

1. Overview — bots stopped, forms checked, firewall and modules at a glance.
2. Anti-bot shield — protect sign-ups without captchas; evidence for abuse reports.
3. Site mail (SMTP) — real mailbox, encrypted password, DMARC-friendly sender.
4. Two-step login — e-mail codes after the password, recovery e-mail, trusted devices; each person can add a login app (Users → Login app).
5. Firewall — log-only or block; attack signatures without word-list false positives.

== Frequently Asked Questions ==

= Which languages? =

English, Spanish (Spain and all Latin American variants), Catalan, German, French, Italian, Portuguese (Portugal and Brazil), Dutch, Polish, Russian, Turkish, Japanese, Simplified Chinese, Korean, Arabic, Hindi, Indonesian, Vietnamese, Bengali, Urdu, Persian, Filipino, Thai, Ukrainian, Swahili, Malay and Tamil. Corrections from native speakers are very welcome, especially for the Asian, African and Middle Eastern languages.

= Who makes it? =

Draco Insomnis is made by [Notorius Vision](https://notoriusvision.com), the team behind [OPNV Systems](https://opnv.systems) and OPNV SOLΞ. It is the open-source security core of OPNV.

The code is free software (GPLv2 or later). The names Draco Insomnis, Notorius Vision, OPNV, OPNV Systems and OPNV SOLΞ, and the dragon logo, are not part of that licence: if you publish a modified version, please give it another name and logo.

= Will real people be rejected? =

Only if they send a sign that people never send, such as a role the form does not offer or a value in the invisible trap field. People with JavaScript turned off or on a VPN are only marked "doubtful" and go through.

= Does it slow the site down? =

Only bots wait, for at most three seconds, and at most ten slow answers per minute across the whole site.

= What does it store? =

For suspicious attempts only: date, address, browser name, username, e-mail, requested role and referring page. Never passwords. Everything is deleted after 90 days, and all of it is removed when the plugin is deleted.

Guardia keeps, in two tables of its own, the list of what it watches and what each scan found: names, paths, versions and fingerprints (a hash of each file, and of each administrator's e-mail), never the content of files. Before cleaning a post or widget it keeps the previous text in its quarantine folder, and the roles it removes stay in that account's data. Its tables are removed when the plugin is deleted.

With the login app on, the app's secret is kept encrypted with a key from wp-config.php, and the backup codes only as fingerprints. Switching the app off, or deleting the plugin, removes them.

= Can it check uploads with an antivirus? =

Yes, if your server runs ClamAV (clamd), as a VPS or your own server can; shared hosting usually cannot. Add `define('DRACO_CLAM_MODE', 'log');` to wp-config.php, and `'block'` once the log looks right: every uploaded file goes to ClamAV on your own server before WordPress or a plugin handles it, and an infected one is refused. If clamd does not answer, uploads go through. Nothing is sent outside your server.

= I lost the phone with my login app =

Log in with one of your backup codes, or choose "Send the code by e-mail instead", then set the app up again in Users → Login app. If you have neither, another administrator can switch your app off from your profile; you are told by e-mail.

== External services ==

Draco works on the site itself. It contacts an outside service only for the features below, all of them off by default or started by an administrator, and always through the WordPress HTTP API.

= Country list (GitHub) =

What and why: the country filter needs a list of which country each IP address belongs to. Draco downloads it from this plugin's GitHub releases (https://github.com/fermatacordis-create/draco-insomnis/releases) together with its SHA-256 checksum, and looks addresses up in that local copy.

When: only while the country filter is switched on, when the list is missing or older than 35 days.

Data sent: nothing but an ordinary download request (the server's IP address and WordPress's usual user agent, which includes the site's address). No visitor data is sent.

Service: GitHub, Inc. Terms of service: https://docs.github.com/en/site-policy/github-terms/github-terms-of-service · Privacy statement: https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement

Data licence: "IP to Country Lite" by DB-IP (https://db-ip.com), Creative Commons Attribution 4.0 (https://creativecommons.org/licenses/by/4.0/).

= Breached passwords (Have I Been Pwned) =

What and why: to refuse passwords that appear in known data breaches.

When: only if "Refuse passwords that appear in known data breaches" is switched on, when a password is chosen (profile, password reset, WooCommerce sign-up) and when someone logs in.

Data sent: the first 5 characters of the SHA-1 hash of that password (k-anonymity). The password itself and its full hash are never sent.

Service: Pwned Passwords, by Have I Been Pwned (https://haveibeenpwned.com/Passwords, API at https://api.pwnedpasswords.com). Terms of use: https://haveibeenpwned.com/TermsOfUse · Acceptable use: https://haveibeenpwned.com/API/v3#AcceptableUse · Privacy policy: https://haveibeenpwned.com/Privacy

= Malicious links (URLhaus, by abuse.ch) =

What and why: to check the links in comments and contact forms against URLhaus, the list of malware distribution sites.

When: only if the administrator adds their own abuse.ch key to wp-config.php, confirms that the site is non-profit or has a Spamhaus subscription, and switches it on. The list is then downloaded twice a day. Not available when Draco is bundled in another product.

Data sent: the administrator's key, to download the list. Nothing visitors write is sent: links are looked up in the local copy.

Free use only for non-profit websites; for commercial use, a Spamhaus subscription (https://www.spamhaus.com/data-access/abusech-api/).

Service: abuse.ch, with Spamhaus Technology Limited. Terms of use: https://abuse.ch/terms-of-use/ · Privacy policy: https://abuse.ch/privacy-policy/

= Phishing links (PhishTank) =

What and why: links in comments and contact forms are checked against PhishTank's list of verified phishing pages.

When: only if switched on in Forms and sign-ups; the list is then downloaded twice a day from data.phishtank.com.

Data sent: a download request, with the administrator's optional key (DRACO_PHISHTANK_KEY in wp-config.php). Nothing visitors write is sent. Commercial use is allowed.

Service: PhishTank, by Cisco Talos. FAQ: https://phishtank.org/faq.php · Terms: https://www.cisco.com/c/en/us/about/legal/cloud-and-software/end_user_license_agreement.html · Privacy: https://www.cisco.com/c/en/us/about/legal/privacy-full.html

= WordPress core and plugin checksums (WordPress.org) =

What and why: Integrity compares core files and the files of plugins from WordPress.org with the official checksums of the installed versions, and «Replace with the official copy» downloads one file.

When: at the first scan after each WordPress update, once per version and language (then kept in uploads).

Data sent: the WordPress version and language, to https://api.wordpress.org/core/checksums/1.0/; for a replacement, the version and that file's path, to https://core.svn.wordpress.org/. For plugins, each installed plugin's slug and version, to https://downloads.wordpress.org/plugin-checksums/; for a replacement, the plugin's slug, version and that file's path, to https://plugins.svn.wordpress.org/. Nothing about the site's files or users.

Service: WordPress.org. Privacy policy: https://wordpress.org/about/privacy/

= Known vulnerabilities (Wordfence Intelligence through OPNV, WPVulnerability, or both) =

What and why: Integrity checks installed plugins, themes and WordPress against known vulnerabilities. Only if switched on; twice a day.

OPNV (default inside OPNV): the whole list is downloaded from https://api.opnv.systems/intel/wordfence/ and searched on the site; nothing about the site is sent. Data: Wordfence Intelligence, Defiant Inc. (https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/), shown with its notices. Privacy: https://opnv.systems/politica-de-privacidad-draco-insomnis/

WPVulnerability: the slugs of installed plugins and themes and the WordPress version are sent. Data CC0: https://www.wpvulnerability.com/license/

= Suspicious links (TweetFeed) =

What and why: links in comments and contact forms are checked against the links security researchers posted in the last 30 days.

When: only if switched on in Forms and sign-ups; the list is then downloaded twice a day from api.tweetfeed.live.

Data sent: a download request. Nothing visitors write is sent. Public domain (CC0).

Service: TweetFeed. Terms: https://tweetfeed.live/tos/ · Privacy: https://tweetfeed.live/privacy/

= Site mail (SMTP) =

What and why: so the site's e-mail is delivered through a real mailbox.

When: only if the administrator sets up Site mail and it passes a test.

Data sent: the e-mails the site sends (recipients, subject and content) and the SMTP user name and password the administrator saved go to the one mail server the administrator chooses, usually their hosting or mail provider, over SMTP with TLS.

The list of common providers on that screen only fills in the form: nothing is downloaded and no provider is contacted unless saved as the mail server.

Service: the mail provider the administrator has an account with, under the terms and privacy policy the administrator accepted with that provider. Draco has no agreement with any of them.

== Changelog ==

= 0.2.5 =
* Forms and sign-ups — TweetFeed as a third list of malicious links (ADR 0007): the links security researchers posted in the last 30 days, public domain (CC0), off by default, also when Draco is bundled. It is not verified, so a listed link never deletes anything: the comment waits for moderation, and the contact message is delivered with one warning at the top (the link written so it cannot be clicked). PhishTank and URLhaus still stop what they find, and are looked at first.
* The three lists behind one interface: the same status, «Download the list now», stale-list warning and notices for each.
* Fixed: uninstalling left PhishTank's settings and list behind; switching URLhaus off also stopped PhishTank's twice-daily download.
* Translations of the new texts in all 27 languages.

= 0.2.4 =
* Integrity — security posture score (ADR 0006): from 100 down, from what Draco already knows (two-step login, open Guardia findings, what the site shows to the web, PHP support, WordPress updates, critical known vulnerabilities, HTTPS); each cause with its points and a link to fix it, the last scores, and no grade until Guardia has its baseline. An open critical problem (a readable .env or .git, a downloadable copy of wp-config.php or of the database, a critical finding or vulnerability) keeps it at D. In Overview and Integrity; nothing is sent anywhere.
* Integrity — «This is expected» for a finding you know is legitimate (your hosting's default page, an administrator you made): it stops counting and is a finding again if it changes or comes back.
* Translations of the new texts in all 27 languages.

= 0.2.3 =
* Integrity — what the site shows to the web (ADR 0005): Guardia asks the site itself for .env, the .git folder, copies left in the WordPress folder or wp-content (.sql, .zip, wp-config.php backups…), folder lists, user names (?author=1 and the users route) and versions (generator tag, X-Powered-By, readme.html). Each check decides by what comes back, never by the status code alone.
* Integrity — «Fix»: block access with a rule in Draco's section of .htaccess (copies can also go to quarantine), «Options -Indexes» for folder lists, hide user names, hide versions. Each fix is checked by asking again, undone at once if it does not work, and can be undone later.
* Hide versions also removes the X-Powered-By header. The firewall and the anti-copy pace limit do not log or count Guardia's own signed checks.
* Translations of the new texts in all 27 languages.

= 0.2.2 =
* Integrity — plugin files against WordPress.org (ADR 0004): a modified file of a plugin from WordPress.org, or a PHP file its release does not have, is reported; «Replace with the official copy» downloads that file and checks its SHA-256, keeping the modified one in quarantine.
* Integrity — code injected into posts and text or HTML widgets (eval, atob, char codes, obfuscated names, scripts from a bare IP, hidden iframes) is found and removed fragment by fragment, with the previous text kept to put back. Changes of the site address are reported.
* Integrity — remove an administrator's rights and give them back, deactivate a plugin without its deactivation code and activate it again, unschedule a task and schedule it again; listed under «Switched off by Guardia».
* Integrity — sealed record: every entry chained by SHA-256 and checked on the screen; the last seal goes to the log and the alert e-mails. Optional: deleting for good, removing rights and switching this off wait for another administrator.
* Translations of the new texts in all 27 languages.

= 0.2.1 =
* Two-step login — login app (ADR 0003): each person can get the login code from an authenticator app instead of e-mail, set up in Users → Login app with a QR code drawn in the browser (nothing is sent anywhere) and confirmed with a code. The app's secret is stored encrypted; each code works once.
* Two-step login — ten one-time backup codes, shown once and downloadable; new codes or switching the app off need an app or backup code. At login: app code first, «Use a backup code», «Send the code by e-mail instead». Every change is e-mailed to the person.
* Two-step login — an administrator can switch off someone's login app from their profile (lost phone); the person is told by e-mail.
* Translations of the new texts in all 27 languages.

Full history: [CHANGELOG.md](https://github.com/fermatacordis-create/draco-insomnis/blob/main/CHANGELOG.md).
