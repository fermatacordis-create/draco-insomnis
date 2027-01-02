=== Draco Insomnis ===
Contributors: opnvsole
Tags: security, firewall, anti-spam, login, smtp
Requires at least: 6.5
Tested up to: 7.2
Requires PHP: 8.0
Stable tag: 0.4.23
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Security for WordPress without captchas: firewall (WAF), integrity checks, spam and fake sign-up blocking, two-step login, SMTP and anti-copy.

== Description ==

Draco Insomnis brings together, in one plugin, the protections a WordPress site usually needs several plugins for, each switched on separately. The firewall and anti-copy start in log-only mode, so you see what they would stop first.

* **Firewall (WAF)**: stops attacks and scanners, and says what each was after.
* **Fake sign-ups**: spots bot registrations without captchas.
* **Forms and comments confirmed by e-mail**: bots do not confirm.
* **Two-step login**: a stolen password alone is no longer enough.
* **Site mail (SMTP)**: login codes, forms and orders actually arrive.
* **Anti-copy**: harder to copy the whole site, and fake crawlers stopped.
* **Vigía**: finds what an intruder changed, cleans it up and scores the site.

Free software, made by Notorius Vision: the open-source security core of OPNV. *Ab insomni custodita dracone.*

= Fake sign-ups =

Draco Insomnis scores every public sign-up on the signs bots leave (direct posts, invented roles, every field filled, rented servers) before the account exists.

* **No captcha.** People never solve puzzles. A hidden trap field and a signed page stamp do the work.
* **Bots are fooled, not warned.** A bot is told "registration complete" after a short, capped wait. No account is created.
* **Doubtful is not guilty.** One weak sign alone (a VPN, an odd username) never rejects a person.
* **Evidence for abuse reports.** Suspicious attempts are kept 90 days and can be downloaded per address as CSV for the network provider.
* **Automatic blocks.** Three bot attempts in a day block the address for a week. Administrators' recent addresses are never blocked.

Protects the registration forms of WordPress, WooCommerce and the RealHomes theme.

= Site mail (SMTP) =

Sends the site's mail through a real mailbox instead of PHP mail().

* **Test before it counts.** Nothing changes until a test message succeeds; changing any setting switches it off until you test again.
* **Encrypted password.** Stored with AES-256-GCM using a key from the site's own security keys.
* **Ready-made settings** for the usual hosts and mail services (Hostinger, IONOS, OVHcloud, Microsoft 365, Google, Brevo, Amazon SES…).
* **Deliverability checks.** Warns when the sender is not on the site's domain or when the domain's DMARC policy will reject PHP mail().
* **Sender that passes DMARC.** The mailbox becomes the visible sender; the original address goes to Reply-To.
* **Log of the last 50 messages** (never their content) and extra addresses for WordPress recovery and password-change alerts.

= Forms and sign-ups =

Holds every contact message, blog comment and new account until the sender confirms from their e-mail.

* **Works with** Contact Form 7, WPForms, Elementor Pro, Divi and RealHomes forms, WordPress and WooCommerce registration, and blog comments.
* **Nothing is lost.** The message is kept exactly as the form built it, attachments included, and delivered when confirmed. Unconfirmed ones are erased after 48 hours.
* **Mail scanners cannot confirm.** Opening the link changes nothing; the person has to press a button.
* **New accounts stay closed** until confirmed: no login, password reset or welcome mail; unconfirmed ones are deleted after 48 hours unless they have content or orders. Accounts created while paying are never held.
* **Block from any row**, by e-mail or IP, for 7 to 90 days. A blocked sender sees the same answer, so they cannot tell.
* **Cannot be used to spam strangers**: the confirmation never carries what the visitor typed, and each address or IP gets few.
* **Malicious links** (optional): links in comments and contact forms are checked against PhishTank and TweetFeed, in copies kept on your server.

Needs working site mail: it only switches on when SMTP is set up.

= Two-step login =

After the right password, WordPress asks for a passkey, or a 6-digit code from an authenticator app or sent by e-mail.

* **For administrators by default**, or for everyone who can edit, or for every user.
* **The code is only sent after the right password**, expires in 10 minutes and allows 5 tries. Repeated failures block the address for 15 minutes.
* **Login app and backup codes** (per person): any authenticator app, set up from a QR code, plus ten backup codes.
* **Passkeys** (per person): a fingerprint, face or PIN instead of a code; they also log in without a password.
* **Trust this device for 7 days** (optional); a new password or e-mail revokes it.
* **Administrator co-sign** (optional): another administrator approves, with their passkey or with their password and login app code, each login or weekly. Emergency exit: `define('DRACO_COSIGN_OFF', true);`.
* **No lock-outs from missing mail.** It only switches on with SMTP working and switches itself off if that connection is forgotten.
* **Recovery e-mails, like a phone's PUK.** Up to three confirmed mailboxes for the code and "Lost your password?".
* **Emergency exit:** `define('DRACO_MFA_OFF', true);` in wp-config.php, for whoever has server access.

= Firewall =

* **Precise signatures, not word lists.** Attacks are matched by their shape, so ordinary messages with words like "select" or "delete" go through.
* **Scanners and probes.** Tools such as sqlmap, WPScan or Nikto, and requests for .env, .git, wp-config backups, phpinfo or known web shells.
* **Files that must never be public.** phpMyAdmin, logs and backup or editor copies (.bak, .old, .swp). update.php is never refused; install.php must be refused in the web server.
* **Starts in log-only mode**, so you can see what it would stop before it stops anything.
* **Says what each attack was after**, naming well-known ones (PHPUnit CVE-2017-9841, PHP-CGI, SPIP).
* **Automatic blocks**: five attacks in 10 minutes block the address for 7 days; it can still read the site, but not log in, post forms or use XML-RPC.
* **Hides the list of user names** from anonymous visitors (?author=1 and the users REST endpoint).
* **Limits failed logins** and always refuses XML-RPC system.multicall and pingbacks.
* **Hide versions** (optional): pages stop saying which WordPress, theme and plugins they run. Keep everything updated.
* **security.txt** (optional): publishes /.well-known/security.txt with your contact and keeps it current.
* **Early protection** (optional): the signatures and the block list run before WordPress loads.
* **Never inspects people who can edit the site** and never blocks an address an administrator used recently. Emergency exit: `define('DRACO_WAF_OFF', true);` in wp-config.php.

= Anti-copy =

* **Content API closed to anonymous visitors.** /wp-json/wp/v2/ lists every post, page and image as JSON; reads there need a login, except the routes you keep open. Pages stay public, and other APIs (forms, shop, embeds) are untouched.
* **Pace limit.** More pages per minute than a person reads, from one address or from one network, get "429 Too many requests" until the minute ends.
* **Search engines are verified** by DNS (Google, Bing, Apple, Yandex), not by name.
* **Fake crawlers** (optional): a request that calls itself ClaudeBot, GPTBot, Googlebot and the like, from an address outside the list its company publishes, is logged or refused before the page is built.
* **Log first.** Both parts have a log-only mode; the log says the kind of route, the answer and the browser.

= Vigía =

Shows what an intruder changed, and what comes back. Nothing changes by itself unless you switch on automatic block.

* **Files against WordPress.org**: core, plugins and every installed theme; a modified file, or PHP the release does not ship, is high. Themes not on WordPress.org are watched, and yours can be marked as trusted.
* **Seen by a visitor**: the home page and newest post, as a Windows computer, a Mac and a phone get them, for code from new sites and ClickFix lures. Optionally, visitors' browsers report new third-party sites.
* **Also watched**: administrators (an e-mail at once for a new one), plugins, must-use plugins, drop-ins, wp-config.php, .htaccess, PHP in uploads, tasks without code, and code injected into posts, widgets, options and post meta.
* **Known vulnerabilities** (optional): Wordfence Intelligence (through OPNV), WPVulnerability or both.
* **Who did it**: each change is confirmed (who, when and how), equal to the official copy, automatic, or «Changed without confirmation», which means «check it», not «attack». «It was me» asks for your passkey and stays in the history.
* **Baseline first**, reviewed once; then only what is new, changes or comes back, each return raising the level. Scans twice a day; e-mails what is medium or worse (optional).
* **Clean up**: official copies, injected code removed, an unknown administrator's rights removed, plugins deactivated, tasks unscheduled. All undoable.
* **Seen from the web**: .env, .git, copies, folder lists, user names and versions, each with an undoable fix.
* **Security posture**: a score from 100 down, with its causes.
* **Sealed record** (a SHA-256 chain); optionally, what cannot be undone waits for another administrator.
* **Contain**: block, quarantine, put back, or delete for good after downloading a copy. Optional automatic block of known web shells.

== Installation ==

1. Install and activate the plugin.
2. Open **Draco Insomnis → Anti-bot shield** and tick **Protect sign-ups**.
3. Open **Draco Insomnis → Site mail (SMTP)**: connect your mailbox, send a test, then switch it on.
4. Open **Draco Insomnis → Forms and sign-ups** and tick **Verify contact forms and sign-ups**.
5. Open **Draco Insomnis → Two-step login** and tick **Ask for a code by e-mail after the password**.
6. Open **Draco Insomnis → Firewall (WAF)**, switch it on in **Log only**, and move to **Block** after a few days.
7. Open **Draco Insomnis → Vigía**, take the baseline and review the list once.
8. If the site is behind Cloudflare or another proxy, the **Anti-bot shield** screen detects it and offers the right **Visitor address** setting with one button; check that "Your address as the plugin sees it" shows your real address.

== Screenshots ==

1. Overview — a security score with what to fix first, and every module at a glance.
2. Anti-bot shield — protects sign-ups without captchas; bots are told "registration complete" and kept as evidence.
3. Firewall (WAF) — start in log-only to see what it would stop; attack signatures without word-list false positives.
4. Fake crawlers — robots that use the name of ClaudeBot, GPTBot or Googlebot are checked against the address list each company publishes.
5. Vigía — a PHP file planted in the uploads folder, flagged high, with block and quarantine buttons.
6. Two-step login — passkeys, a login app or an e-mail code after the password; recovery e-mails and trusted devices.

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

Vigía keeps, in two tables of its own, the list of what it watches and what each scan found: names, paths, versions and fingerprints (a hash of each file, and of each administrator's e-mail), never the content of files. Before cleaning a post or widget it keeps the previous text in its quarantine folder, and the roles it removes stay in that account's data. Its tables are removed when the plugin is deleted.

Draco also records each plugin, theme or WordPress version installed, updated, activated, deleted or edited, and each privileged role given: when, by which user, how they confirmed it, the versions and a fingerprint of the code. Never the content of files. It stays on your site. A year after something is no longer installed, its rows are emptied, user name included; all of it is removed when the plugin is deleted.

With the login app on, the app's secret is kept encrypted with a key from wp-config.php, and the backup codes only as fingerprints. Switching the app off, or deleting the plugin, removes them.

= Why is a form message «held, no e-mail sent»? =

Bots write strangers' addresses in contact forms, and each stranger would get a confirmation they never asked for. So submissions from rented-server networks, and those past 20 confirmations an hour (filter `draco_insomnis_gate_mails_per_hour`), are held without sending any. The visitor sees the usual answer, and you can still let a real one through with «Deliver now». The site mail list shows what became of each confirmation that did go out: waiting, confirmed or expired.

= Can it check uploads with an antivirus? =

Yes, if your server runs ClamAV (clamd), as a VPS or your own server can; shared hosting usually cannot. Add `define('DRACO_CLAM_MODE', 'log');` to wp-config.php, and `'block'` once the log looks right: every uploaded file goes to ClamAV on your own server before WordPress or a plugin handles it, and an infected one is refused. If clamd does not answer, uploads go through. Nothing is sent outside your server. Vigía shows whether ClamAV answers, how old its signatures are and what it last found.

= Does Draco find ClickFix? =

ClickFix is a fake «verify you are human» box on a hacked site that copies a command to the visitor's clipboard and asks them to paste it into Windows' Run box. Vigía finds it where it is usually hidden: in the files of every installed theme (compared with WordPress.org), in posts, widgets, options and post meta, and in the home page and newest post read as a Windows computer, a Mac and a phone get them, including the scripts they load. With the report-only content policy on, visitors' browsers also report a site the pages had never loaded from. A lure shown only by country or on the first visit may not show to the scan, which reads the pages from the server. Two-step login and the firewall make the stolen-password break-in these campaigns rely on harder.

= Is my site ready for post-quantum cryptography? =

Vigía's «Quantum readiness» card shows what can be observed. Once a day Draco opens one connection from your server to your own site's address and records the TLS version, the certificate, its key and its expiry, with a score over what it could see and a history. It warns, and e-mails once, about an RSA 2048 key, TLS 1.2 or older, and a certificate that expires in under 14 days (Let's Encrypt's 90-day certificates renew well before that). Post-quantum key agreement (such as X25519MLKEM768) is negotiated by the web server and PHP cannot see it, so it is shown as unknown and left out of the score. Draco never changes TLS or server settings, nothing is sent to anyone else, and this score is not part of the security posture.

= What is early protection? =

It runs the firewall's signatures and the block list before WordPress and its plugins load, through PHP's auto_prepend_file, so an attack on a vulnerable plugin is refused before that plugin's code runs. Draco writes a small file in the site's root (draco-insomnis-early.php) and one section in .htaccess (Apache with mod_php, LiteSpeed) or .user.ini (PHP-FPM), checks that PHP really loads it, and undoes the change by itself if the server ignores it or the site stops answering. On PHP-FPM it takes effect within about five minutes. Another auto_prepend_file (Wordfence and others) is left alone. Logged-in people and the addresses administrators used go to the normal firewall. Switch it off in Draco → Firewall, not by deleting the file; `define('DRACO_WAF_OFF', true);` in wp-config.php stops it from the next request.

= Does Draco patch vulnerable plugins? =

Not the plugin's code, but it shields it. With Known vulnerabilities on (Vigía), when an active plugin has a known vulnerability that works without logging in, Draco keeps visitors who are not logged in away from that plugin's AJAX and form actions, REST routes and PHP files until it is updated: critical and high ones are blocked, medium ones recorded. Logged-in users are not affected. A vulnerability that does not go through those entry points is not covered, so the update is still the fix.

= Can I use passkeys? =

Yes, with Two-step login on: each person adds them in Users → Passkeys (the site must use HTTPS). On new sites every user is offered one, not only administrators; with WooCommerce, customers find the button in My account too. After the password the login asks for the passkey; «Log in with a passkey» on the login page needs no password at all. Passkeys only work on your site, so a fake login page cannot catch them, and the site keeps only their public keys.

= Can an account open only with its passkey? =

Yes, if the person chooses it: Users → Passkeys → «Log in only with my passkey». Then the password, even with the code by e-mail or the login app, is not enough: only the passkey opens the account. Never add a passkey on a device other people use: anyone who can unlock that device could log in. If every device with the passkey is lost, an administrator removes the passkeys and the account accepts the password and the other ways again.

= Why does Draco ask for my passkey before installing a plugin? =

A stolen session (a copied cookie) is enough to install a plugin with hidden code. So with Two-step login on, installing, updating, activating, editing or deleting plugins and themes, and giving someone an administrator role, ask the person to confirm with their passkey, login app or a code by e-mail. One confirmation covers the next 10 minutes. Login → «Ask for a passkey before changing code» switches it off.

= What is strict mode? =

An option (off by default) for sites that are already set up the way you want, above all when several people or clients are administrators. While it is on, Draco's settings can be seen but not changed, Draco cannot be deactivated or deleted from the dashboard, and nobody can remove other people's passkeys or login app. The firewall, Vigía, alerts, logging in and the rest of the site keep working as usual. To change something, an approved administrator asks for an unlock file in Draco → Strict mode and uploads it next to wp-config.php by FTP or the hosting file manager: the settings then stay open for 15 minutes, for that person in that session. The file works once, and every switch on, switch off and unlock is e-mailed to the approved administrators and the owner. So a stolen password, session or passkey is not enough to switch Draco off. Make sure you can upload files before you switch it on; `define('DRACO_STRICT_OFF', true);` in wp-config.php is the way out in an emergency.

= I lost the phone with my login app =

Log in with one of your backup codes, or choose "Send the code by e-mail instead", then set the app up again in Users → Login app (and remove that phone's passkey in Users → Passkeys). If you have neither, another administrator can switch your app off from your profile; you are told by e-mail.

= I lost my passkey =

Passkeys kept in a synced password manager (iCloud Keychain, Google Password Manager, 1Password…) come back by themselves on a new device signed in to the same account. A passkey on a hardware key has no copy. The site keeps only the public key, so it cannot give a passkey back: register two and keep your backup codes. Without them, another administrator can remove your passkeys from your profile, and an approved administrator who can upload files to the server can get back in with a file from the login page.

== External services ==

Draco works on the site itself. It contacts an outside service only for the features below, all of them off by default or started by an administrator, and always through the WordPress HTTP API.

= Country list (GitHub) =

What and why: the country filter needs a list of which country each IP address belongs to. Draco downloads it from this plugin's GitHub releases (https://github.com/fermatacordis-create/draco-insomnis/releases) together with its SHA-256 checksum, and looks addresses up in that local copy.

When: only while the country filter is switched on, when the list is missing or older than 35 days.

Data sent: nothing but an ordinary download request (the server's IP address and WordPress's usual user agent, which includes the site's address). No visitor data is sent.

Service: GitHub, Inc. Terms of service: https://docs.github.com/en/site-policy/github-terms/github-terms-of-service · Privacy statement: https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement

Data licence: "IP to Country Lite" by DB-IP (https://db-ip.com), Creative Commons Attribution 4.0 (https://creativecommons.org/licenses/by/4.0/).

= Crawler address lists (Anthropic, OpenAI, Perplexity, Google, Microsoft, Apple) =

Only if «Fake crawlers» is switched on, once a day: Draco downloads the address lists these companies publish for their crawlers and compares them, on the site, with requests that use a crawler's name. Only ordinary downloads are made (user agent «Draco Insomnis/<version>»); no site or visitor data is sent.

* Anthropic: https://claude.com/crawling/bots.json · Privacy: https://www.anthropic.com/legal/privacy
* OpenAI: https://openai.com/gptbot.json, searchbot.json, chatgpt-user.json · Privacy: https://openai.com/policies/privacy-policy/
* Perplexity: https://www.perplexity.ai/perplexitybot.json, perplexity-user.json · Privacy: https://www.perplexity.ai/hub/legal/privacy-policy
* Google: https://developers.google.com/static/crawling/ipranges/ · Privacy: https://policies.google.com/privacy
* Microsoft: https://www.bing.com/toolbox/bingbot.json · Privacy: https://privacy.microsoft.com/privacystatement
* Apple: https://search.developer.apple.com/applebot.json · Privacy: https://www.apple.com/legal/privacy/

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

= WordPress core, plugin and theme checksums (WordPress.org, OPNV) =

What and why: Vigía compares core files, the files of plugins from WordPress.org and every installed theme with the official copies of the installed versions, and «Replace with the official copy» downloads one file.

When: at the first scan after each WordPress update, once per version and language (then kept in uploads).

Data sent: the WordPress version and language, to https://api.wordpress.org/core/checksums/1.0/; for a replacement, the version and that file's path, to https://core.svn.wordpress.org/. For plugins, each installed plugin's slug and version, to https://downloads.wordpress.org/plugin-checksums/; for a replacement, the plugin's slug, version and that file's path, to https://plugins.svn.wordpress.org/. OPNV's version, if installed, to https://downloads.notoriusvision.com/opnv/wp-swnv/checksums/ (privacy: https://opnv.systems/politica-de-privacidad-draco-insomnis/). For each installed theme, slug and version, to download that release's ZIP from https://downloads.wordpress.org/theme/. Nothing about the site's files or users.

Service: WordPress.org. Privacy policy: https://wordpress.org/about/privacy/

= Scripts the site's own pages load =

What and why: at each Vigía scan, up to 10 scripts that the home page and newest post load from other sites are read, to look for ClickFix lures.

Data sent: an ordinary request to the site that already serves that script to every visitor (the server's IP address and a browser's user agent). Nothing about users.

= Known vulnerabilities (Wordfence Intelligence through OPNV, WPVulnerability, or both) =

What and why: Vigía checks installed plugins, themes and WordPress against known vulnerabilities. Only if switched on; twice a day.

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

= 0.4.23 =
* «External services» names the official list of OPNV that Vigía reads since 0.4.22. Nothing else changes for the site.

= 0.4.22 =
* Draco compares OPNV with the official list of its release, as it does with plugins from WordPress.org. An automatic update of OPNV whose files match now says «Automatic update, matches the official copy», instead of listing it as a change nobody can check.

= 0.4.21 =
* The page that approves another administrator's login is clearer. It is one closed panel again (its lower part could look cut off), it names the account whose passkey you need, and when you finish it says that the login continues in the other window, with a button to close this one.

= 0.4.20 =
* Draco speaks your language when installed from WordPress.org too. Its own translations into 26 languages now come in this package as well. The translation of WordPress.org still comes first, and Draco's own fills the texts it lacks, so they no longer appear in English.

= 0.4.19 =
* Fixed: when two requests ran at once during an update, the one that was not updating could end with a PHP error, and the record of that change was completed a few minutes later. It is now completed at once, with no error.

= 0.4.18 =
* Vigía now says who did it. Each plugin, theme or WordPress version installed, updated or edited, and each new administrator, is shown as confirmed (who, when and how), equal to the official copy, automatic, or «Changed without confirmation». The last one means «check it», not «attack», and its e-mail lists it first.
* «It was me»: if a change without confirmation was yours, say so with your passkey, login app or e-mail code. The history keeps both things.
* On hosts that serve wordpress.org downloads from their own copy, such as Hostinger, Vigía's check of plugins and themes no longer stays incomplete because one of them is not on wordpress.org, and those themes are now watched.

= 0.4.17 =
* Administrator co-sign (optional, off by default), reviewed by three independent audits. «Send the approval link» now reaches the other administrators. Only another administrator approves, never the account logging in nor its recovery e-mails, and they confirm it is them with their passkey, or with their password and login app code. A password alone never approves.
* Co-sign never locks anyone out: an administrator with nobody who can approve keeps their own two steps. A passkey or the login app counts for approving from the day after it is added, and for a day after a new password or e-mail only a passkey approves.
* Co-sign hardened: approvals count only from the approval page in the same browser, «It was not me» is final, attempts are limited per address and per account, every refused co-signature gets the same answer, logins through other plugins are co-signed too, and remembered devices end whenever co-sign or the e-mail code is switched.
* Recovery file: when its 15-minute session ends, the sessions opened during it end too.

= 0.4.16 =
* Anti-copy: new «Fake crawlers», off by default. Requests that use the name of ClaudeBot, GPTBot, Googlebot or another well-known crawler from an address that company does not use get «Forbidden». The real crawlers and people are never touched.

= 0.4.15 =
* With administrator co-sign on, logging in with a passkey goes straight to the approval: the password is no longer asked.
* New option, off by default: ask for the second approval once every 7 days on each device.

= 0.4.14 =
* Every setting now explains in plain words what it does and what it can break, and the Strict mode screen explains what strict mode is.

= 0.4.13 =
* Vigía: a read-only «Quantum readiness» card (TLS version, certificate key and validity, a score over what can be observed and a daily history), with warnings for weak keys, old TLS and certificates about to expire.

= 0.4.12 =
* Login: each person can choose «Log in only with my passkey» (no e-mail code or login app as the second step), with a serious warning about shared devices.

= 0.4.11 =
* Vigía: a new PHP file in the media folder is looked at within the hour, not at the next scan. It also reads names like shell.php.jpg, and a harmless index.php there is only a note.

= 0.4.10 =
* Login: deleting a plugin or theme now also asks the person to confirm it is them first, like installing or updating does.

= 0.4.9 =
* Login: installing, updating, activating or editing plugins and themes, and giving someone an administrator role, first ask for the person's passkey (or login app, or a code by e-mail). One confirmation lasts 10 minutes.
* Strict mode (off by default): Draco's settings change, and Draco can be switched off, only after uploading an unlock file to the server.
* Passkeys: offered to every user on new sites, with a «Log in with a passkey» button in WooCommerce's My account.
* Firewall: shown as «Firewall (WAF)».

= 0.4.8 =
* Login: an approved administrator who lost every way in can get back in by uploading a file to the server, once, to set up a new passkey. On by default; the Login screen switches it off.
* Passkeys: the screen says that pressing Enter does not add a passkey.
* Hide versions: X-Powered-By is removed on the REST API, wp-login.php and admin-ajax.php too.
* Vigía: one rule blocks the readme and changelog files of every plugin and theme.

= 0.4.7 =
* No change in the WordPress plugin. This version fixes the web set-up of the server edition, which could not be started from a browser.

= 0.4.6 =
* Guardia, the module behind the Integrity screen, is now called Vigía, and so is its screen. Only the name changes: the same checks, settings and behaviour.
* Vigía's screen has a short line under its name: what it does in one sentence.

= 0.4.5 =
* Firewall: optional early protection runs the attack signatures and the block list before WordPress and its plugins load (auto_prepend_file in .htaccess or .user.ini). Draco checks that it works and undoes it by itself if not.
* The emergency switch DRACO_WAF_OFF also stops early protection, from the next request.

= 0.4.4 =
* Speed: the switches read on every visit are saved with their defaults and loaded with WordPress's other options, so fewer database queries per request; with Redis or Memcached the counters live in the cache.
* With «Hide the user list» on, the users sitemap is gone too.
* Permissions-Policy no longer names interest-cohort (FLoC).
* Forms: a page stamp older than 30 days is a small mark, never a verdict on its own.
* PrestaShop, Joomla, Drupal and Moodle: an e-mail as soon as a new administrator appears.

= 0.4.3 =
* The other editions catch up: site mail (SMTP for Drupal and the server edition; a check, a test and a log for PrestaShop, Joomla and Moodle), and PHP never runs from the media folders of PrestaShop and Joomla (Drupal: its own rule is checked). The WordPress plugin itself does not change.

= 0.4.2 =
* Two-step login: new switch (off by default) so customers, subscribers and everyone else can add a passkey or the login app for themselves; with WooCommerce, a card in My account → Account details.
* Integrity: PHP in the media folder never runs from the web (checked after each write and undone if the site stops answering).
* Integrity: scheduled tasks name their plugin, and tasks of active plugins are no longer findings; «decode» only when the decoded text runs.

= 0.4.1 =
* Forms: no confirmation e-mail to strangers. Submissions from rented-server networks, and past 20 confirmations an hour (filter `draco_insomnis_gate_mails_per_hour`), are held without sending one; «Deliver now» still lets a real one through.
* Site mail: each confirmation shows whether it is waiting, confirmed or expired; held ones say why.
* Plugins screen: «Settings | Documentation» links in Draco's row; screen introductions in a white panel.

= 0.4.0 =
* No changes in the WordPress plugin. Its version follows Draco's, whose Python edition gains Draco Agent: an antivirus for Linux servers with root, with real-time scanning, quarantine and behaviour alerts (see the project's README).

= 0.3.3 =
* Integrity — every installed theme is compared, not only the active one and its parent: a switched-off theme's PHP files can still be opened from the web (ADR 0012). On a site updated from 0.3.2, the first read of the inactive themes is the baseline, not news.
* Integrity — a theme that is not on WordPress.org can be marked as trusted: who did it, when and at which version are recorded, and its watched files are marked as expected. It is still watched; an update keeps the trust.
* Integrity — the home page and newest post are read as a Windows computer, a Mac and a phone get them, one read at a time; what only some of them see says so.
* Integrity — Third parties: the other sites the pages load scripts, frames and styles from. An optional report-only content policy (off by default) makes visitors' browsers report a site that is not on the list, to the site itself; nothing is blocked and a report is never a finding.
* Integrity — ClamAV card: the mode set in wp-config.php, whether clamd answers, its engine and signature dates, and the last malware found.

= 0.3.2 =
* Integrity — the active theme (and its parent) is compared with its release on WordPress.org, HTML templates of block themes included; a modified file can be replaced with the official copy. Themes not on WordPress.org are watched for changes, and their updates are not alerted file by file (ADR 0011).
* Integrity — the home page and the newest post are read as a visitor gets them: a new site the pages load code from, code that builds its own code, and the marks of ClickFix (a fake «verify you are human» box that copies a command and tells the visitor to paste it into Win+R) are findings, also inside up to 10 scripts the pages load.
* Integrity — the database check reads every option and post meta too (header and footer code plugins, theme settings, page builders, Elementor's custom code) and code saved without a <script> tag; injected fragments can be removed and put back.
* Integrity — an e-mail at once when an account becomes an administrator, with who did it and from where, instead of waiting for the next scan.
* Integrity — several findings at once, as in WordPress' own lists: the bar is above and below each table, «Mark all» in its header and footer, and every row action that needs no code can be applied to the marked rows (also in Switched off, Quarantine and Plugin shield).

= 0.3.1 =
* Plugin shield (ADR 0010) — while an active plugin has a known vulnerability that works without logging in (Integrity → Known vulnerabilities), visitors who are not logged in cannot reach its AJAX and form actions, its REST routes and, where the server reads .htaccess, its PHP files opened directly. Critical and high ones are blocked at once, medium ones only recorded; you can choose per plugin. It lifts when the plugin is updated or switched off, and the administrators get one e-mail when a plugin starts being blocked. A stopgap, not a fix: update the plugin.

= 0.3.0 =
* Passkeys (ADR 0009) — Users → Passkeys: each person adds passkeys (phone, computer or security key), names them, sees when they were last used and removes them with the password; an administrator can remove someone's (lost phone). After the password the login asks for the passkey first, and the login app, backup codes and the e-mail code stay under it. A counter that goes back (a copied key) is refused and the person is told.
* Passkeys — «Log in with a passkey» on the login page, without username or password: the passkey must check the person (fingerprint, face or PIN), so it counts as both steps. Blocked addresses and accounts the lock refuses stay out, and accounts that need a co-signature are sent to their password. A switch in Two-step login.
* Passkeys are checked on this site with no library (ES256, RS256 and Ed25519 keys, attestation «none»): the site keeps only their public keys, and nothing is sent anywhere.
* Laravel edition — passkeys: routes, two tables, the @dracoPasskeys script and the draco.passkey middleware (off by default: DRACO_PASSKEYS=true).

= 0.2.8 =
* Integrity — the question before an action and its result (marked as expected, blocked, moved to quarantine…) show in a panel in the middle of the screen, instead of the browser's own box and a line at the top of the page.
* Integrity — several findings at once: mark rows in Findings or in the baseline list and choose «This is expected», «No longer expected», «Block access», «Lift the block», «Move to quarantine» or «Replace with the official copy». Each goes through the same checks as its own button; the panel then says on how many it was done and which could not be.
* Python edition — uploads through ClamAV in the ASGI and WSGI adapters, and `python -m draco_insomnis.clam` with `scan <folder>`, the same as in the PHP editions (ADR 0008). Off by default; nothing leaves the server.

= 0.2.7 =
* Integrity — one «Save» for the four switches of the Scan card (scan by itself, e-mail alerts, automatic block, another administrator) instead of three. Each switch keeps its rule: automatic block still asks for the e-mail code, and switching «another administrator» off still waits for one; when both answer, both notices are shown. Only what changed acts, so saving no longer writes «automatic block off» to the log each time.

= 0.2.6 =
* Uploads through ClamAV (ADR 0008), where the server runs clamd (a VPS or your own server; shared hosting usually cannot): `define('DRACO_CLAM_MODE', 'log');` in wp-config.php, then `'block'`. Every uploaded file goes to ClamAV on your own server before WordPress or a plugin handles it, also those of editors and administrators; an infected one is refused with a page that says so. If clamd does not answer, uploads go through. Nothing is sent outside the server.
* Server edition and Laravel: the same check (`clam_mode`; `DRACO_CLAM_MODE`), plus `draco clam` and `draco scan <folder>` in the server edition.
* Server edition: «draco clam» and «draco status» read the version of clamd 1.5, which can switch VERSION off (as Ubuntu does), and tell «answers, but does not say its version» from «does not answer».
* Co-signature on the login screen: the second administrator's username and password, and «Send the approval link», next to the account's own, so a direct or a remote co-signature takes one step. Left empty, the co-signature page follows as before.
* Co-signature: typing the account that is signing in as the co-signer now says so, instead of «could not be verified». The co-signature and login code pages end with «Log in again» and «Go to the site» buttons that login skins cannot hide.
* Translations of the new texts in all 27 languages.

Full history: [CHANGELOG.md](https://github.com/fermatacordis-create/draco-insomnis/blob/main/CHANGELOG.md).
