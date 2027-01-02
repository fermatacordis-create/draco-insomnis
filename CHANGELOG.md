# Changelog

Every version of Draco Insomnis. The WordPress.org page shows only the latest ones.

## Next version

* Integrity — OPNV, which is not on WordPress.org, is compared with the official list of its release, published next to its download (ADR 0025). An automatic update of OPNV whose files match now says «Automatic update, matches the official copy» instead of «there is no official copy to compare it with». A modified file, or a PHP file the release does not have, is reported as for a WordPress.org plugin. «Replace with the official copy» says that this plugin must be installed again from its download. The new texts are translated into 26 languages.

## 0.4.21

* Login — the page that approves another administrator's login is one closed panel in every state (question, approved, rejected, expired, own login). With some login skins its lower part looked cut off and the message was easy to miss. It names the account whose passkey is needed, and when it ends it says that the login continues in the other window and offers «Close this window» (if the browser refuses, it says to close it by hand). The new texts are translated into 26 languages.
* Python agent — one changed file no longer makes it read its whole database (#264), BusyBox is judged by the command it runs (#265), and an old alert is answered after acting on it (#266).

## 0.4.20

* Languages — the package from WordPress.org now carries Draco's own translations too, as the one from GitHub does. The WordPress.org translation still comes first, and Draco's own fills the texts it lacks; before, those appeared in English there. Nothing calls load_plugin_textdomain() any more, which WordPress.org discourages: the plugin tells WordPress where its files are, and WordPress loads them when a text is first needed.

## 0.4.19

* Vigía — with two requests at once, one updating plugins, the other could reach its end after Draco's own files were replaced, and fail with «Class Origin not found» while completing its rows of the record of operations. Nothing was lost: the scheduled task completed them a few minutes later, and the first scan marked the change «checking». What completing a row needs is now loaded when the row is opened, and anything else that fails there leaves the rows to the scheduled task instead of a PHP error. Found while testing updates of OPNV.

## 0.4.18

* Vigía — confirmed, automatic and unconfirmed changes (ADR 0024, steps 1 and 2). Draco records each plugin, theme or WordPress version installed, updated, activated, deleted or edited, and each privileged role given: who, how it ran, which confirmation was behind it and a fingerprint of the code it left. Findings and e-mails then say where each change came from: confirmed, equal to the official copy, automatic, made by a person who was not asked, or «Changed without confirmation». The files decide, not only the clock: an operation counts when what is on the site is still what it left. An edited or deleted row of the record confirms nothing.
* Vigía — new versions of plugins, themes and WordPress are now findings. One that nobody confirmed, a new plugin and a return to an older version are at least medium. The e-mail lists the unconfirmed ones first and carries the seal of the record.
* Vigía — «It was me» asks for the passkey, the login app or an e-mail code every time, alone or for several changes at once, and adds one more sealed entry: the history keeps what the change was at first. The answer appears next to its form.
* Vigía — on hosts whose own plugin serves the downloads of wordpress.org and makes an error of any other answer (Hostinger's «Smart Auto Updates»), «not on wordpress.org» looked like a failed download. The check of plugin and theme files stayed incomplete in every scan, themes that are not on wordpress.org were not watched, and everything was asked again each time. Draco now listens to wordpress.org's own answer.
* Languages — in the package from GitHub, which carries Draco's own translations, the WordPress.org translation still comes first and Draco's own fills the texts it lacks. Before, those appeared in English. The package from WordPress.org carries no translations: there, the texts not translated yet stay in English. The new texts are translated into 26 languages.
* Python agent — an infected file and its entry in the record are saved together, so an agent stopped in between no longer leaves an infected file that the record never mentions.

## 0.4.17

* Login — with administrator co-sign on, «Send the approval link» now also goes to the other administrators, not only to recovery e-mails 2 and 3 of the account logging in. Before, an administrator without those two e-mails got no link at all. No address of the account logging in ever receives it, and that account cannot approve itself. If nothing could be sent, the page says why (nobody to send it to, too many requests this hour, or the site could not send e-mail) instead of waiting. The log keeps who asked, who approved or rejected, and the result (ADR 0022, step 0). Co-sign stays optional and off by default.
* Login — co-sign now means another person (ADR 0022, step 1). Only other administrators receive the approval link and approve: recovery e-mails 2 and 3 no longer do, because they may be the same person's other mailboxes. To press «Approve», the administrator also confirms who they are with their passkey or password (or is already logged in as themselves); having the e-mail is not enough. An administrator with no other administrator keeps their own two steps instead of being locked out. Reloading the page after sending the link no longer sends new links nor cancels an approval.
* Login — co-sign hardened after an external review (ADR 0022, step 2). A password alone never approves: the approver uses their passkey, or their password and a login app code (or a backup code), also when co-signing by hand. Only administrators with a passkey or the login app co-sign; if nobody else has one, the administrator signing in keeps their own two steps, and the settings screen names who cannot approve yet. For 24 hours after a new password or e-mail, only the passkey approves. «Approve» and «It was not me» count only from the approval page in the same browser. Failed attempts count per IPv6 /64 and per account and reach `wp_login_failed`. «It was not me» is final, with 15 minutes without new links. A co-signature serves one sign-in, and switching co-sign or the e-mail code ends what was pending. The e-mail code step refuses the login if the co-signature step did not run. Passwords with quotes or backslashes now co-sign.
* Login — co-sign hardened after a second review (ADR 0022, step 3). A passkey or login app added today does not approve or co-sign until the next day, so a session cannot add one and approve at once; one the approver already had still approves. Until then that administrator does not count as a co-signer, and nobody is locked out. If another plugin removes the co-signature step, a second guard refuses the login whether the e-mail code is on or off. Logins proved by another plugin (single sign-on, magic links) are co-signed too; the browser's existing session and application passwords are not asked again. A right password with a wrong code answers and counts like a wrong password and no longer closes the co-signer's login app. Creating or deleting the co-sign or e-mail code option ends what was pending. A failed co-signature on the login screen is reported under the co-signer's name too.
* Login — co-sign hardened after a third review (ADR 0022, step 4), without locking anyone out. A co-signer whose only factor is the login app does not count for a day after a new password or e-mail, so the others are never left waiting for someone who cannot approve: they keep their own two steps that day. Passwords set by other plugins or scripts start that day too; a re-hash at login does not. Remembered devices end whenever co-sign, the e-mail code or the 7-day option is switched, also from WP-CLI or a script. A remembered device never counts for a login proved by another plugin. Co-signing by hand answers the same to every refusal and counts each one, so it tells nothing about the co-signer's account, and only real co-signers can co-sign there. A recovery-file session is never taken as an already co-signed one, and when it ends, the sessions opened during it end too.

## 0.4.16

* Anti-copy — fake crawlers (ADR 0021). Many robots copy sites under the name of a well-known crawler (ClaudeBot, GPTBot, Googlebot…). Anthropic, OpenAI, Perplexity, Google, Bing and Apple publish the addresses their crawlers use; Draco downloads those lists once a day and answers «Forbidden» to a request that uses one of those names from any other address. People never see it, and the real crawlers are never touched. A list that could not be downloaded for ten days stops counting, so nobody is refused because of an old list.
* With early protection on, the check runs before WordPress loads; otherwise as soon as the plugins load. Fake crawlers are counted per day in a small file, and only a sample goes to the firewall's list, so a flood of them never becomes a flood of database rows. Off by default, because the lists are downloaded from those companies' sites (see «External services» in the readme); start with «Log only». The Anti-copy screen shows each list, its date and the count per day.

## 0.4.15

* Login — with administrator co-sign on, «Log in with a passkey» no longer sends you back to your password: after the passkey only the co-signature is asked, and the passkey is asked once (ADR 0020).
* Login — new option, off by default: «Ask for the second approval once every 7 days on each device». Every login still needs the passkey, or the password and the code, even on a trusted device. A new password or e-mail, an approver who is no longer an administrator, or switching the option off ends it at once. Whoever approves is told that it lasts 7 days.

## 0.4.14

* Strict mode — its screen now explains what it does: what it protects you from, what is locked while it is on, what keeps working, how to change something with an unlock file, what you need before switching it on, the way out in an emergency and when to use it.
* Settings — every option now says in plain words what it does and what it can break. Among them: the country filter can shut you out of the login when you log in from somewhere new; «Log only» still refuses blocked addresses and applies the failed-login limit; «Only approved accounts» shuts the others out at once and forgets every approval when switched off; co-sign needs a second person for every administrator's login; the visitor address applies to all of Draco; unconfirmed messages and accounts are deleted after 48 hours; the plugin shield can stop a vulnerable plugin's forms for visitors; the pace limit can reach shared networks. Each lock-out risk names its way back in wp-config.php. Less jargon everywhere, in every language.
* «Withdraw approval» now asks before it acts, and «Make new backup codes» says the old ones stop working. The Overview shows the co-sign and firewall lines only when those are on. No behaviour changed.

## 0.4.13

* Vigía — quantum readiness (ADR 0015, phases 1 and 2). A read-only card shows what cryptography the site's entry point presents today, seen from the server: the TLS version, the certificate's key, its validity and its chain, with a score over what could be observed (for example «70 / 70 observable») and a daily history. Post-quantum key agreement (such as X25519MLKEM768) is negotiated by the web server and PHP cannot see it, so it is shown as unknown and left out of the score; rows that cannot be observed are never counted as passed. Checked once a day and with «Check now». It does not count in the security posture score.
* Warnings on that card, and one e-mail for each new one through Vigía's alerts: an RSA key shorter than 3072 bits, TLS 1.2 or older, and a certificate that expires in under 14 days or has expired. Certificates that renew by themselves (Let's Encrypt lasts 90 days) give no warning.
* Draco only observes: it changes no TLS or server setting. Uninstalling removes what the card keeps.

## 0.4.12

* Login — «Log in only with my passkey» (ADR 0009, addendum). A person who has a passkey can choose, in Users → Passkeys, that their account opens only with it: after the password the second step is the passkey alone, with no e-mail code, login app or backup code, and a trusted device is not enough. The confirmation before changing code then takes only the passkey too. «Log in with a passkey» without a password works as before; application passwords are not changed.
* It is the person's choice, never imposed. Switching it on needs the password and a ticked box under two warnings: never on a shared phone or computer (anyone who can unlock it could log in), and how to get back in if every device is lost. Switching it off needs the password. The person gets an e-mail both times.
* It ends by itself with the last passkey: when the person removes it, or when an administrator uses «Remove the passkeys (lost phone)». Administrators also have the recovery file (ADR 0018). The filter `draco_insomnis_passkey_only_allowed` refuses it on a site.
* Passkeys — a serious warning about shared devices above «Add a passkey», and a line in WooCommerce's invitation: only on a phone or computer that nobody else uses.

## 0.4.11

* Vigía — a new PHP file in the media folder is looked at within the hour, not at the next scan (up to 12 hours later). Every hour Draco lists only the names of the PHP files in uploads, for 5 seconds at most; one the last scan did not see starts the scan at once, which reports, e-mails and, with «Block web shells by itself», blocks as always. Nothing is moved or deleted. Only once there is a baseline and Vigía scans by itself.
* Vigía now reads every name the uploads rule refuses to run: also `shell.php.jpg`, `.phps` and `wp-config.php.bak`, which it did not list before. Such files already there may show up once.
* A new PHP file in uploads that cannot do anything (an `index.php` «Silence is golden», static HTML) is a note, not a warning, so it sends no e-mail.

## 0.4.10

* Login — the confirmation before changing code now also covers deleting: a plugin's or theme's «Delete», the bulk «Delete» on Plugins and its «Yes, delete these files» step, and the quick deletes of the Plugins and Themes screens (the REST routes were already covered). The confirmation screen and the setting's description say so, in every language.

## 0.4.9

* Login — confirm it is you before changing code (ADR 0017, phase 1; on whenever Two-step login is on). Installing, updating, activating or editing a plugin or theme, and giving someone an administrator-level role (a new user, a role change, the bulk change), first ask the person to confirm with their passkey (it starts by itself), a code from the login app or a backup code; someone with neither gets a code by e-mail, unless the site chose «Without a passkey: not allowed». One confirmation covers 10 minutes of that session (5 to 15, in Login). It covers the dashboard, admin-ajax and the REST routes for plugins, themes and users' roles; application passwords, automatic updates and what other plugins do by themselves are not asked. The settings that already need the account-lock confirmation are left as they were. `define('DRACO_STEPUP_OFF', true);` in wp-config.php switches it off. Deleting a plugin is not asked yet.
* Strict mode (ADR 0019; off by default; Draco → Strict mode). Draco's settings can be seen but not changed, Draco cannot be deactivated or deleted from the dashboard, and other people's passkeys and login apps cannot be reset, until an approved administrator asks for an unlock file and uploads it next to wp-config.php. Then the settings stay open for 15 minutes, only for that person and that session; the file works once and is deleted. Switching strict mode on or off and every unlock are e-mailed to the approved administrators and the site owner's address, and logged. Draco's own automatic work goes on as before. `define('DRACO_STRICT_OFF', true);` in wp-config.php switches it off.
* Passkeys for every user. Login → «Everyone else can switch it on for themselves» is now on by default on new sites, so customers and authors can add a passkey too; it is offered, never imposed. With WooCommerce, «My account» shows «Log in with a passkey» under its login form, and the account dashboard invites people without one to add it. Sites that already had Draco keep their choice: the setting is in Login.
* Firewall — the menu, the screen title and the readme now say «Firewall (WAF)».
* Uninstalling also removes the new options and what strict mode and the confirmation keep per user.

## 0.4.8

* Login — get back in by uploading a file to the server (ADR 0018). An approved administrator who lost the passkey, the login app and the e-mail asks for a file on the login page («I have lost every way in, but I can upload files to the server»), uploads it next to wp-config.php within 15 minutes, and is let in once, for 15 minutes, only to add a passkey or the login app and change the password. The file does not name the account, works once and is deleted; the other administrators and the recovery e-mails are told, and it is logged. On by default; Login → «Get back in by uploading a file to the server» switches it off. Request limits: 3 an hour per person, 10 per site.
* Passkeys — pressing Enter in the name field still adds nothing, on purpose; the screen now says so: a line under the field, and a message that points to «Add a passkey». A form sent without the passkey gets a warning instead of «The passkey could not be checked».
* Hide versions — `X-Powered-By` is removed on the REST API, wp-login.php and admin-ajax.php too. It was only removed on pages, because `send_headers` does not run for those.
* Vigía — checks whether plugins' readme files can be read (they tell which plugins the site runs, and their versions). «Block access» covers the readme and changelog of every plugin and theme with one .htaccess rule, kept only if it works.

## 0.4.7

* Server edition, web set-up: «Start» answered «not found» in every browser. Its pages asked for no Referer at all (`Referrer-Policy: no-referrer`), so browsers sent `Origin: null` on the page's own forms, which the set-up refuses as another site. They now send `same-origin`: the secret address still never leaves for another site. Tests with curl had not seen it, because curl sends whatever Origin it is given.

## 0.4.6

* Guardia is now called Vigía, and its screen «Integrity» too (ADR 0016). Only the name changes: the same checks, settings and behaviour, and options and code keep their names. The screen has a line under its name: «Watches the site and isolates dangerous files when possible.»
* Server edition: a web set-up with no terminal (ADR 0014).
  * The owner of a site uploads `wizardsetupdraco-<random>.php` by FTP or the file manager and opens it with HTTPS. Whoever presses «Start» first keeps it.
  * They choose the site's settings, which all start in «log». They give three e-mail addresses, all different: each receives a code and `draco-llave.zip` with the key.
  * «Save and close» needs the three codes. Root's new `draco-insomnis-wizard.timer` then writes the site's `[site:<host>]` section of draco.ini, tests it, and deletes the set-up file and the key.
  * To change something later, upload a new set-up file together with `draco-llave.php`. Without the key the set-up answers 404; at the fifth wrong attempt it deletes itself. Deleting `.draco-huella.php` by FTP starts afresh.
  * The uploaded file holds no code, only an Ed25519 signature: Draco's guard answers for it, so a changed or fake file never runs and is deleted.
  * Only HTTPS. `X-Forwarded-Proto` counts only from a proxy declared in draco.ini.
  * The set-up closes after 15 minutes without use, after one hour in any case, and a file uploaded more than an hour before it is first opened is too old.
  * New commands: `draco wizard`, `draco wizard run` and `draco wizard forget <host>`.
* Server edition: `notify` accepts several addresses separated by commas, and the mail queue carries attachments.

## 0.4.5

* Firewall — early protection (off by default; Draco > Firewall > «Early protection»): the firewall rules and the block list run through PHP's `auto_prepend_file`, before WordPress and its plugins load, so an attack on a vulnerable plugin is refused before that plugin's code runs. Draco writes a small file in the site's root (`draco-insomnis-early.php`) and its own section in `.htaccess` (Apache with mod_php, LiteSpeed) or `.user.ini` (PHP-FPM), checks with a signed request that PHP really loads it, and undoes the change by itself if the server ignores it or the site stops answering. Another `auto_prepend_file` (Wordfence and others) is left alone. Requests with a login cookie and the administrators' addresses go to the normal firewall; an address on the block list is refused only on logins, XML-RPC and POST. The settings it reads are written to `uploads/draco-insomnis/early-config.php` whenever the firewall or the block list changes and expire after three days, so a Draco that stops running goes quiet; what the guard stops lands in the firewall's list and counts towards the automatic block. Deactivating Draco takes the section out; uninstalling also removes its files, except the small file in the root after `.user.ini`: PHP-FPM may read the old line for some minutes more, and that file does nothing without Draco. `define('DRACO_WAF_OFF', true);` stops it from the next request: the guard runs before wp-config.php is read, so Draco deletes the guard's settings file, and without it every request goes through. Tested on LiteSpeed (Hostinger) and on nginx with PHP-FPM.

## 0.4.4

* PrestaShop, Joomla, Drupal and Moodle — an e-mail as soon as a new administrator appears (on by default), as in WordPress: who the account is, who made the change (someone logged in, the server's command line, or nobody) and from which address. Draco keeps the list of administrators (SuperAdmin employees, Super Users, Drupal's admin roles and user 1, Moodle's site administrators) and compares it when the CMS saves a user and every 10 minutes (Drupal also on cron; Moodle on every request at no cost and in its daily task), so an account written straight into the database is found too. The first check only keeps the list; each account is told once; at most 20 e-mails a day, and every one is in the events list as `admin:new`. A switch in each edition's settings turns the e-mail off.
* Speed — the switches Draco reads on every visit are saved with their defaults when it is activated or updated, and loaded with WordPress's other options: a site that never opened Draco's settings no longer asks the database once per switch on each request. Values a site already chose stay as they are. The addresses administrators used, the CSP report switch and the country list are loaded the same way, and the country list is no longer read at all while the country filter is off.
* Speed — with a persistent object cache (Redis, Memcached) the anti-copy and firewall counters live in the cache instead of the database (filter `draco_insomnis_counters_in_cache` to keep them in the database).
* Firewall — with «Hide the user list» on, the users sitemap (`wp-sitemap-users-1.xml`) is gone too: it listed every author's login slug, the same list `?author=` gives away.
* Security headers — `interest-cohort=()` is no longer in the Permissions-Policy (all editions): FLoC is gone from every browser and naming it only adds a warning in the console.
* Forms — a page stamp older than 30 days counts as «page stamp too old», a small mark (15 points) that alone never makes a bot: a stamp harvested once and replayed for months stops passing as a fresh visit, while a page cached for a week still does. The setting `stamp_max_days` (option `draco_stamp_max_days` in WordPress) changes the days; 0 means never.

## 0.4.3

* Drupal — new tab «Site mail»: the site's mail through a real mailbox (SMTP) instead of PHP's mail(). The password is kept encrypted with the site's hash salt; the switch that makes it the mail system of the whole site only works after a test that went through with the same settings, and switching it off, or removing the module, puts back the mail system there was before. The last 30 messages are listed with their result.
* PrestaShop, Joomla and Moodle — a «Site mail» section: whether the site's own mail settings are likely to reach an inbox (PHP's mail(), a server without encryption, mail switched off), a «Send a test» button through them, and the last 20 messages Draco sent with their result. Their SMTP stays in the CMS's own settings.
* PrestaShop and Joomla — PHP in the media folders never runs from the web (on by default), as in WordPress since 0.4.2: a section in the `.htaccess` of `img/` and `upload/` (PrestaShop) or of the media folders `images/` and `files/` (Joomla) refuses `.php`, `.phtml`, `.phar` and double extensions such as `.php.jpg`. Checked with harmless probes and undone by itself if the server does not obey (nginx), the site stops answering or a picture stops loading; a switch turns it off, a «Check again» button shows the result, and uninstalling removes the section. PrestaShop writes it on install and on update to 0.4.3; Joomla on the first visit to the administrator, and checks it again every 30 days.
* Drupal — Drupal already keeps PHP from running in its files folder with its own `.htaccess`; Draco now checks, every 30 days and from a button in the settings, that the server obeys it, and the status report shows an error when it does not (nginx needs a server rule).
* Server edition — mail through a real mailbox: `smtp_*` keys in draco.ini, the password apart in a root-only file (`sudo draco mail password`), `draco mail test <addr>`, and a systemd timer that sends what the sites queued, so the PHP users never see the password.

## 0.4.2

* Two-step login — a new switch, off by default: «Everyone else can switch it on for themselves». With it on, customers, subscribers and anyone the site does not require it of can add a passkey or set up the login app; from then on their login asks for it too, and without one they log in with the password alone. With WooCommerce, a «Passkeys and login app» card in My account → Account details leads to the two set-up screens, the only part of wp-admin customers are let into.
* Integrity — PHP in the media folder never runs from the web (on by default): a section in `wp-content/uploads/.htaccess` refuses `.php`, `.phtml`, `.phar` and double extensions such as `.php.jpg`. Each write keeps a copy of the previous file and is checked with harmless probes; it is undone by itself if the server does not obey (nginx), the home page stops answering or a picture stops loading. A switch in Integrity turns it off, and uninstalling removes the section.
* Integrity — scheduled tasks name the plugin they belong to; tasks of active plugins, and tasks that come back after their plugin re-creates them, are no longer findings.
* Integrity — «decode» is only reported when the decoded text is run, not when a plugin merely decodes data.

## 0.4.1

* Forms — no confirmation e-mail goes to strangers any more. Bots write other people's addresses in contact forms, comments and sign-ups; Draco now holds, without sending the confirmation, what comes from rented-server networks (Vultr and EDIS ranges added) and anything past 20 confirmations an hour (filter `draco_insomnis_gate_mails_per_hour`). The visitor sees the usual answer, and «Deliver now» still lets a real one through.
* Site mail — the list shows what became of each confirmation that went out: «Sent · waiting for confirmation», «Sent · confirmed» or «Sent · expired without confirmation»; held ones say why.
* Plugins screen — «Settings | Documentation» links in Draco's row, and each screen's introduction in a white panel, one paragraph per idea.
* PrestaShop, Drupal, Joomla and Moodle — Spanish: the trusted-proxies note no longer says «plugin» in the modules, and the Joomla address line names the field «IP del visitante».
* Draco Agent — the summary file and the optional Hub report run on their own thread, so a long rescan after new signatures no longer holds them back.

## 0.4.0

* Draco Agent (Python edition, ADR 0013) — a new antivirus and light EDR for Linux hosts where you have root, run by systemd: `python -m draco_insomnis.agent run`. It needs clamd and has no dependencies.
  * **Inventory:** incremental, so a second pass only scans what changed (on 100,000 files, 0.08 % of the first pass).
  * **Scanning:** a priority queue, and a rescan of what matters when the signatures change.
  * **Quarantine:** with restore, and a purge confirmed by the item's id.
  * **Record:** sealed with a SHA-256 chain.
  * **API:** local REST on a unix socket with a token (OpenAPI 3.1).
  * **Real time:** with fanotify (inotify as the fallback); new files in /tmp, uploads and web roots are scanned in about a second.
  * **Risk score** for files with no signature: hidden or encoded code, double extensions, programs in temporary folders, new files. Files that still match their Debian package score lower.
  * **Behaviour rules that only alert:** shells started by the web server, programs run from /tmp, download-and-run, new persistence (cron, systemd, SSH keys) and new listening ports. Alerts are kept as counters, with passwords masked, and stopping a process needs a person and the alert's id.
  * **A read-only summary file** for a dashboard (`/run/draco-public/summary.json`), with no paths or command lines.
  * **An optional summary for the OPNV Hub**, off by default. It sends only counts, versions, signature names and SHA-256, and ignores any command in the answer.
* Automatic quarantine is off by default: a detection is recorded and shown, and quarantine is a person's action.
* The WordPress plugin and the other editions have no changes in this version; their version number follows Draco's.

## 0.3.3

* Integrity — every installed theme is compared, not only the active one and its parent: a switched-off theme's PHP files can still be opened from the web (ADR 0012). On a site updated from 0.3.2, the first read of the inactive themes is the baseline, not news.
* Integrity — a theme that is not on WordPress.org can be marked as trusted: who did it, when and at which version are recorded, and its watched files are marked as expected. It is still watched; an update keeps the trust.
* Integrity — the home page and newest post are read as a Windows computer, a Mac and a phone get them, one read at a time inside the scan's time budget; what only some of them see says so («only for: phone»).
* Integrity — Third parties: the other sites the pages load scripts, frames and styles from, kept by host name. An optional report-only content policy (off by default, `report-uri` only) makes visitors' browsers report a site that is not on the list to `/?draco-csp-report=1`; nothing is blocked, reports are limited (8 KB, 60 a minute per address, 600 an hour) and never become findings.
* Integrity — ClamAV card: the mode set in wp-config.php, whether clamd answers and where, the engine and signature dates (a warning past 3 days), and the last malware found and last error.

## 0.3.2

* Integrity — the active theme (and its parent) is compared with its release on WordPress.org, HTML templates of block themes included; a modified file can be replaced with the official copy. Themes not on WordPress.org are watched for changes, and their updates are not alerted file by file (ADR 0011).
* Integrity — the home page and the newest post are read as a visitor gets them: a new site the pages load code from, code that builds its own code, and the marks of ClickFix (a fake «verify you are human» box that copies a command and tells the visitor to paste it into Win+R) are findings, also inside up to 10 scripts the pages load.
* Integrity — the database check reads every option and post meta too (header and footer code plugins, theme settings, page builders, Elementor's custom code) and code saved without a <script> tag; injected fragments can be removed and put back.
* Integrity — an e-mail at once when an account becomes an administrator, with who did it and from where, instead of waiting for the next scan.
* Integrity — several findings at once, as in WordPress' own lists: the bar is above and below each table, «Mark all» in its header and footer, and every row action that needs no code can be applied to the marked rows (also in Switched off, Quarantine and Plugin shield).

## 0.3.1

* Plugin shield (ADR 0010) — while an active plugin has a known vulnerability that works without logging in (Integrity → Known vulnerabilities), visitors who are not logged in cannot reach its AJAX and form actions, its REST routes and, where the server reads .htaccess, its PHP files opened directly. Critical and high ones are blocked at once, medium ones only recorded; you can choose per plugin. It lifts when the plugin is updated or switched off, and the administrators get one e-mail when a plugin starts being blocked. A stopgap, not a fix: update the plugin.

## 0.3.0

* Passkeys (ADR 0009) — Users → Passkeys: each person adds passkeys (phone, computer or security key), names them, sees when they were last used and removes them with the password; an administrator can remove someone's (lost phone). After the password the login asks for the passkey first, and the login app, backup codes and the e-mail code stay under it. A counter that goes back (a copied key) is refused and the person is told.
* Passkeys — «Log in with a passkey» on the login page, without username or password: the passkey must check the person (fingerprint, face or PIN), so it counts as both steps. Blocked addresses and accounts the lock refuses stay out, and accounts that need a co-signature are sent to their password. A switch in Two-step login.
* Passkeys are checked on this site with no library (ES256, RS256 and Ed25519 keys, attestation «none»): the site keeps only their public keys, and nothing is sent anywhere.
* Laravel edition — passkeys: routes, two tables, the @dracoPasskeys script and the draco.passkey middleware (off by default: DRACO_PASSKEYS=true).

## 0.2.8

* Integrity — the question before an action and its result (marked as expected, blocked, moved to quarantine…) show in a panel in the middle of the screen, instead of the browser's own box and a line at the top of the page.
* Integrity — several findings at once: mark rows in Findings or in the baseline list and choose «This is expected», «No longer expected», «Block access», «Lift the block», «Move to quarantine» or «Replace with the official copy». Each goes through the same checks as its own button; the panel then says on how many it was done and which could not be.
* Python edition — uploads through ClamAV in the ASGI and WSGI adapters, and `python -m draco_insomnis.clam` with `scan <folder>`, the same as in the PHP editions (ADR 0008). Off by default; nothing leaves the server.

## 0.2.7

* Integrity — one «Save» for the four switches of the Scan card (scan by itself, e-mail alerts, automatic block, another administrator) instead of three. Each switch keeps its rule: automatic block still asks for the e-mail code, and switching «another administrator» off still waits for one; when both answer, both notices are shown. Only what changed acts, so saving no longer writes «automatic block off» to the log each time.

## 0.2.6

* Uploads through ClamAV (ADR 0008), where the server runs clamd (a VPS or your own server; shared hosting usually cannot): `define('DRACO_CLAM_MODE', 'log');` in wp-config.php, then `'block'`. Every uploaded file goes to ClamAV on your own server before WordPress or a plugin handles it, also those of editors and administrators; an infected one is refused with a page that says so. If clamd does not answer, uploads go through. Nothing is sent outside the server.
* Server edition and Laravel: the same check (`clam_mode`; `DRACO_CLAM_MODE`), plus `draco clam` and `draco scan <folder>` in the server edition.
* Server edition: «draco clam» and «draco status» read the version of clamd 1.5, which can switch VERSION off (as Ubuntu does), and tell «answers, but does not say its version» from «does not answer».
* Co-signature: when someone types the account that is signing in as the co-signer, the page now says so (another administrator has to co-sign with their own account) instead of the neutral «could not be verified». The attempt still counts towards the lock-out and is still logged as COSIGNER_EQUALS_PRIMARY. Translated into all 27 languages.
* Co-signature on the login screen: the second administrator's username and password, and «Send the approval link», sit next to the account's own, so a direct or a remote co-signature takes one step. Left empty, the separate co-signature page follows as before. Enter still logs in. Filter draco_insomnis_cosign_on_login_form (default true) hides them.
* The co-signature and login code pages end with «Log in again» and «Go to the site» buttons inside the panel, instead of the «← Back to log in» link that login skins often hide.
* Translations of the new texts in all 27 languages.

## 0.2.5

* Forms and sign-ups — TweetFeed as a third list of malicious links (ADR 0007): the links security researchers posted in the last 30 days, public domain (CC0), off by default, also when Draco is bundled. It is not verified, so a listed link never deletes anything: the comment waits for moderation, and the contact message is delivered with one warning at the top (the link written so it cannot be clicked). PhishTank and URLhaus still stop what they find, and are looked at first.
* The three lists behind one interface: the same status, «Download the list now», stale-list warning and notices for each.
* Fixed: uninstalling left PhishTank's settings and list behind; switching URLhaus off also stopped PhishTank's twice-daily download.
* Translations of the new texts in all 27 languages.

## 0.2.4

* Integrity — security posture score (ADR 0006): from 100 down, from what Draco already knows (two-step login, open Guardia findings, what the site shows to the web, PHP support, WordPress updates, critical known vulnerabilities, HTTPS); each cause with its points and a link to fix it, the last scores, and no grade until Guardia has its baseline. An open critical problem (a readable .env or .git, a downloadable copy of wp-config.php or of the database, a critical finding or vulnerability) keeps it at D. In Overview and Integrity; nothing is sent anywhere.
* Integrity — «This is expected» for a finding you know is legitimate (your hosting's default page, an administrator you made): it stops counting and is a finding again if it changes or comes back.
* Translations of the new texts in all 27 languages.

## 0.2.3

* Integrity — what the site shows to the web (ADR 0005): Guardia asks the site itself for .env, the .git folder, copies left in the WordPress folder or wp-content (.sql, .zip, wp-config.php backups…), folder lists, user names (?author=1 and the users route) and versions (generator tag, X-Powered-By, readme.html). Each check decides by what comes back, never by the status code alone.
* Integrity — «Fix»: block access with a rule in Draco's section of .htaccess (copies can also go to quarantine), «Options -Indexes» for folder lists, hide user names, hide versions. Each fix is checked by asking again, undone at once if it does not work, and can be undone later.
* Hide versions also removes the X-Powered-By header. The firewall and the anti-copy pace limit do not log or count Guardia's own signed checks.
* Translations of the new texts in all 27 languages.

## 0.2.2

* Integrity — plugin files against WordPress.org (ADR 0004): a modified file of a plugin from WordPress.org, or a PHP file its release does not have, is reported; «Replace with the official copy» downloads that file and checks its SHA-256, keeping the modified one in quarantine.
* Integrity — code injected into posts and text or HTML widgets (eval, atob, char codes, obfuscated names, scripts from a bare IP, hidden iframes) is found and removed fragment by fragment, with the previous text kept to put back. Changes of the site address are reported.
* Integrity — remove an administrator's rights and give them back, deactivate a plugin without its deactivation code and activate it again, unschedule a task and schedule it again; listed under «Switched off by Guardia».
* Integrity — sealed record: every entry chained by SHA-256 and checked on the screen; the last seal goes to the log and the alert e-mails. Optional: deleting for good, removing rights and switching this off wait for another administrator.
* Translations of the new texts in all 27 languages.

## 0.2.1

* Two-step login — login app (ADR 0003): each person can get the login code from an authenticator app instead of e-mail, set up in Users → Login app with a QR code drawn in the browser (nothing is sent anywhere) and confirmed with a code. The app's secret is stored encrypted; each code works once.
* Two-step login — ten one-time backup codes, shown once and downloadable; new codes or switching the app off need an app or backup code. At login: app code first, «Use a backup code», «Send the code by e-mail instead». Every change is e-mailed to the person.
* Two-step login — an administrator can switch off someone's login app from their profile (lost phone); the person is told by e-mail.
* Translations of the new texts in all 27 languages.

## 0.1.49

* Integrity — contain what Guardia finds (ADR 0002): block access to a file in .htaccess, checked by a request to a harmless probe, never to the file; move it to a quarantine outside the web folder, and put it back; replace a modified core file with the official copy from WordPress.org; delete for good only after downloading a ZIP copy, with the e-mail code when two-step login applies.
* Integrity — optional automatic block of known web shells in uploads (their name or marks and dangerous calls), off by default.
* Translations of the new texts in all 27 languages.

## 0.1.48

* Integrity — «Review the baseline» lists only what is still on the site, with the levels of today's rules: what was removed after the first scan (a line says how many) and harmless files no longer show as high.

## 0.1.47

* Integrity — known vulnerabilities from both sources at once: «Both» searches the Wordfence list through OPNV here and asks WPVulnerability too; the same vulnerability is shown once, and each finding says where it comes from.

## 0.1.46

* Server edition — its engines now have a namespace of their own, so a Draco plugin, Laravel package or CMS module of another version on the same server keeps working next to it (before, that site could stop answering).

## 0.1.45

* Integrity — a PHP file in the root, wp-admin or wp-includes that holds no real code (static HTML such as a hosting's default page, an emptied leftover, Wordfence's firewall loader) is listed as a note, not an alarm. Anything with real code stays high.
* Integrity — a scheduled task that no code handles cannot run anything: a note, never an e-mail.
* Interface — the «Changes saved» notice appears in the middle of the screen, also on phones.

## 0.1.44

* Integrity — known vulnerabilities (optional, off by default): installed plugins (also inactive ones), themes and WordPress checked twice a day, with level, CVE, link and the version that fixes each one; new high or critical ones by e-mail. Plugins closed on WordPress.org are listed too.
* Integrity — two sources: Wordfence Intelligence through OPNV (the whole list is downloaded and searched on the site: nothing about the site is sent; default inside OPNV) or WPVulnerability (asked one plugin at a time; default in the standalone plugin). WordPress gets the fix of its own branch.

## 0.1.43

* Integrity (new) — Guardia compares WordPress core files with the official checksums from WordPress.org and watches administrators, plugins, must-use plugins, drop-ins, configuration files, PHP in uploads and scheduled tasks without code. The first scan is a baseline you review once; afterwards it shows what is new, changes or comes back after being removed, with a level that rises on each return. It only looks, never changes anything.
* Integrity — scans by itself twice a day, reading files a few seconds at a time, and sends an e-mail when it finds something medium or worse (both optional, on by default). A card in the Overview.
* Two-step login — "Send the code again" after 30 seconds, and a reminder to look in the spam folder.
* Two-step login — administrator co-sign can be approved from recovery e-mails 2 and 3 with a one-time link, without a second administrator account. It cannot be switched on while nobody could approve your next login.
* Forms — links in comments and contact forms checked against PhishTank (optional), also when Draco is bundled in OPNV. URLhaus stays in the standalone plugin.
* Anti-bot shield — detects whether Cloudflare or another proxy sits in front of the site and offers the right "Visitor address" setting with one button.
* Firewall — fixed: the security.txt contact and policy were not saved on the first try when other settings changed too; a wrong value is now kept and explained.
* Screens — "Changes saved" is a floating notice, and the lists of recent attacks read without a horizontal scroll bar (cards on narrow screens).
* Translations — the new texts in all 39 languages.

## 0.1.42

* Firewall — the list of recent attacks says what each one was after (configuration and keys, backup copies, logs, server information pages, database tools, installers, known exploits, back doors) and names well-known attacks such as PHPUnit CVE-2017-9841, PHP-CGI or SPIP. It also shows the answer the visitor got and the whole browser string.
* Firewall — rows from an administrator's address, such as your own tests, are marked, cannot be reported and do not count in the 7-day summary.
* Evidence — the CSV for abuse reports has two new columns: what the attack was after and the known attack's name.
* Translations — the new texts in all 39 languages.

## 0.1.41

* Firewall — "Hide versions" (off by default): takes the generator tags out of pages and feeds, and turns "?ver=" of styles and scripts into a code that still changes on every update, on public pages only.
* Firewall — "Publish /.well-known/security.txt" (off by default), with the contact you choose; its expiry date renews itself. Only when WordPress is at the root of the domain.
* Anti-copy — the log shows the answer the visitor got, the kind of route (content, search, user accounts) and the whole browser string. In log-only mode the event is written after WordPress answered.
* Server edition — "draco audit" warns before it starts that a firewall may block the address that runs it, and stops and says BLOCKED if that happens.
* Translations — the new texts in all 39 languages.

## 0.1.40

* Firewall — also refuses the installers of a site that is already installed (Drupal and WordPress), phpMyAdmin, logs such as error_log and debug.log, and backup or editor copies (.bak, .old, .orig, .swp). update.php is never refused. Prompted by the Drupal installer flaws exploited in November 2026 (SA-CORE-2026-017 and 019).

## 0.1.39

* Site mail — fixed: opening the screen with the server of a known provider put that provider's port and encryption in the form instead of the saved ones; saving then switched SMTP off. They are now filled in only when you choose a provider.
* Site mail — the server, username and sender name fields look like the others.

## 0.1.38

* Recovery e-mails — the screen always shows the three slots in order, with their state; a change under way asks for its code inside its own slot. Its tab has a light: green with three addresses, amber with some, grey with none.
* Recovery e-mails — fixed: the last address could be removed while the login code was required. It now stays.
* Overview — the checklist says whether the PHP version of the site still gets security updates, and warns 90 days before they end. Tested with PHP 8.5.
* Translations — the new texts in all 39 languages; curly quotes in Spanish.

## 0.1.37

* Translations — every screen added since 0.1.27 (co-signature, trusted devices, recovery e-mails, malicious links, mail provider notes, block list) is now translated in all 39 languages. The Latin American Spanish translations had fallen behind and now match Spanish (Spain).
* Mail — the countries in the provider list are written in English in the code, so each language can translate them on translate.wordpress.org.

## 0.1.36

* Forms — forms that Draco does not build can use its shield: draco_insomnis_form_fields() prints the hidden stamp and trap fields, and draco_insomnis_form_check() returns false when the shield judges the sender a bot. Callers check function_exists() first, as older versions do not have them.
* Forms — new filter draco_insomnis_form_held: after its wp_mail(), such a form learns whether the message waits for the sender to confirm, so it can say "check your e-mail". New action draco_insomnis_form_released, with the context, the mail's header lines and the id, when the sender confirmed and the held mail was delivered.

## 0.1.35

* Login — a second administrator's co-signature now belongs to the one login attempt that was co-signed (a secret cookie of that browser, bound to its address and browser), not to the account: another login with the same password must be co-signed on its own.
* Login — the co-signature and the e-mail code run after every other login check (WordPress core, lockout and security plugins, Draco's firewall), on WordPress's authenticate filter, and the session is opened with WordPress's own functions and the wp_login action.
* Forms — the response buffer used to replace the success text of Divi, RealHomes and Elementor is always closed at the end of the request, also when another component left a buffer open on top of it.
* Abuse reports — Draco no longer looks up the abuse contact on rdap.org: the administrator writes the address. The abuse report screen contacts no outside service.
* Readme — "Site mail (SMTP)" explains that the provider list only fills in the form and that Draco calls no provider by itself.

## 0.1.34

* WordPress — changes asked by the WordPress.org plugin review: one "External services" section in this readme (what each service is, when it is called, what is sent, terms and privacy links); rdap.org is only asked when the administrator presses "Find the abuse contact"; mail held for verification no longer writes attachments to disk; inputs read from the request are sanitised; the output buffer is closed; tables are only marked as created once they exist.
* WordPress — optional URLhaus check (abuse.ch) for links in comments and forms, off by default, with the owner's own key. Free use only for non-profit websites; for commercial use, a Spamhaus subscription.
* Firewall — values past the per-request limit or nested too deep are no longer skipped: they are joined and scanned.
* The WordPress ZIP no longer carries the engine files only the other CMS editions use.

## 0.1.33

* WordPress — co-signature by a second administrator (optional, under Two-step login): after the right password, another administrator approves the login before the e-mail code. The session is always the first administrator's; the second one never gets a session. Service accounts and application passwords cannot co-sign, and every approval is one-shot and expires.
* WordPress — up to three recovery e-mails per account (the old single address moves over by itself), and one auth_id that links the co-signature, the code and the session in the evidence. A trusted device skips only the e-mail code, never the co-signature.
* WordPress — Site mail: choose the provider by country, with presets built from each provider's own help pages. Forms and Site mail can clear their recent lists and unblock addresses from the same screen.
* WordPress — optional microphone=(self) in the security headers, only for the site's own voice commands of OPNV-WP (off by default; embeds still cannot use the microphone).
* Amharic and Uzbek in every CMS: 29 languages.
* "Made in Menorca." in the footer of every Draco screen.
* docs/identity/: the policy for administrator identities, the design of the health checks (verification on demand, with a code) and the certification of the identity layer, tied to its commit and CI run.

## 0.1.32

* Java and Kotlin: Draco as a Jakarta Servlet filter for Spring Boot 3 and 4, Tomcat, Jetty, Undertow and Jakarta EE servers (settings from application.properties, web.xml or DRACO_INSOMNIS_* variables), and as a Ktor 3 plugin, with no dependencies: firewall, block list, country filter, anti-copy pace, security headers, review requests and CrowdSec. Run inside real Spring Boot (Tomcat) and Ktor (Netty) apps. The two jars are in the release.
* Rust: Draco as a tower layer for axum and as actix-web middleware, with the same features, run inside real axum and actix-web servers. The crate is in the release.
* Both match byte-wise like PHP, check the same shared test cases and use the same store keys as every other edition. All packages are in the signed checksums, the build provenance and the SBOM.

## 0.1.31

* Go: Draco as a Caddy module (xcaddy build --with github.com/fermatacordis-create/draco-insomnis/go/caddy@v0.1.31, directive draco_insomnis), a Traefik plugin and net/http middleware, on the standard library only: firewall, block list, country filter, anti-copy pace, security headers, review requests and CrowdSec. Tested inside real Caddy and Traefik 3.6.
* Ruby: Draco as Rack middleware for Rails, Sinatra, Hanami and Roda, with no dependencies, the same features, run inside real Rails and Sinatra on Puma. The gem is in the release.
* .NET: Draco as ASP.NET Core middleware (minimal APIs, MVC, Razor Pages, Blazor Server; .NET 8 or newer), with no dependencies beyond ASP.NET Core, options from appsettings.json, the same features, run inside real Kestrel apps. The NuGet package is in the release.
* Every new edition checks the same shared test cases as PHP, matches byte-wise like PHP, and uses the same store keys, so one Redis can serve apps in several languages. All packages are in the signed checksums, the build provenance and the SBOM.

## 0.1.30

* Python: Draco for FastAPI, Starlette, Flask and Django (ASGI and WSGI middleware), with no dependencies: firewall, block list, country filter, anti-copy pace, security headers, review requests and CrowdSec, checked against the same shared test cases as PHP and JavaScript and run inside real FastAPI, Flask and Django. Wheel and source archive in the release; on PyPI as draco-insomnis once a maintainer approves it.
* Static sites: draco-insomnis-static-0.1.30.html, one page that writes, in your browser, the .htaccess (Apache and LiteSpeed), nginx include, Netlify or Vercel headers, or a Cloudflare Worker for a site of plain HTML. It refuses files that should never be public (.git, .env, backups) and known scanners, adds security headers and a Content-Security-Policy. Tested on Apache 2.4, nginx and Hostinger's LiteSpeed, where it also stopped two probes the CDN let through (PHPUnit eval-stdin.php and a web shell name).
* WordPress: the settings pages use the full width, and the panels of Two-step login share one row.

## 0.1.29

* JavaScript (Node.js and Cloudflare Workers) now does what the PHP editions do:
  - "This is a mistake": with review: { secret, onRequest }, the 403 page carries the signed review form; the request reaches onRequest. Same signatures, limits and trap as PHP, checked with shared test cases.
  - The visitor's country without Cloudflare: new GeoFile from draco-insomnis/geo reads the same monthly country list as the PHP editions (DB-IP Lite, CC BY 4.0), locally, and keeps it fresh.
  - CrowdSec both ways: with crowdsec: { url, apiKey } the bans of your own CrowdSec join the block list in the background, at most once a minute; crowdsecLine() writes evidence lines for the CrowdSec parser in server/crowdsec.

## 0.1.28

* Magento 2.4 and Mage-OS: the module DracoInsomnis_Magento (draco-insomnis-magento-0.1.28.zip, by hand in app/code or with Composer). Firewall, block list, country filter and anti-copy pace limit before the full page cache, for the storefront, the REST API and GraphQL (JSON bodies inspected too); the admin panel is never inspected. Anti-bot shield on "Create an Account", password rules on every customer password (also through the API), security headers, review requests from the block page, and bin/magento draco:status, draco:evidence, draco:block, draco:reviews, draco:test and draco:cleanup. Settings in Stores > Configuration > Advanced > Draco Insomnis; everything starts off. In 25 languages (Magento has no Tamil or Urdu).
* A full SBOM (CycloneDX 1.6) with every release: every package with its SHA-256 and SHA-512 and package URL, the shared engines file by file, the Docker image by digest and its base, the country data, and every outside service Draco can talk to, when and what it sends. Validated against the schema and attested by GitHub.

## 0.1.27

* Accounts that can change the site (WordPress, off by default, under Two-step login). Administrators, editors and shop managers only work once the owner approved them: an account created by an attack, by a vulnerable plugin or straight in the database cannot log in, through the login form, cookies, application passwords or XML-RPC. If the site e-mail, its address, the default role or open registration change without an approved administrator, every privileged account is paused and the owner gets a one-time link (24 hours) at the e-mail kept when the lock was switched on. Emergency exit for whoever has the server: define('DRACO_LOCK_OFF', true); in wp-config.php. Not on multisite yet.
* The abuse report screens (0.1.25) and the new lock are translated into the 27 languages.
* JavaScript: draco-insomnis is on npm (npm install draco-insomnis). From this version on, each release stages it on npm from GitHub Actions without any stored token, and a maintainer approves it there with two-factor authentication.

## 0.1.26

* Draco for JavaScript: the firewall, block list, country filter, anti-copy pace and security headers for Node.js and Cloudflare Workers, in a package with no dependencies (draco-insomnis-js-0.1.26.tgz in the release, signed like the others). Middleware for Express (also Directus) and Koa (also Strapi), and a wrapper for Workers with Workers KV. The signatures are the same as in PHP: both languages run the same test cases. Not yet in JavaScript: the review request on the block page, the country without Cloudflare, and CrowdSec.

## 0.1.25

* Abuse reports, always reviewed by a person. From "Evidence" there is now "Report": Draco finds the abuse contact of the network that owns the address in the public registry (RDAP, through rdap.org, for ARIN, RIPE NCC, APNIC, LACNIC and AFRINIC) and writes a factual draft in English with the evidence (UTC times, what was attempted, the program's name). The administrator reads it, edits it and sends it; replies go to the administrator e-mail. At most 5 a day and one per address every 30 days, and every report sent is listed. The draft reminds the network that the machine is probably compromised: nothing is ever sent to the attacker. Server edition: draco report <ip> prints the draft and sends it only with --send.

## 0.1.24

* Supply chain: every release is now signed with Sigstore by GitHub Actions (keyless, nothing stored), each package has a GitHub build provenance attestation, the release carries a CycloneDX SBOM, and the Docker add-on image is signed too. SECURITY.md explains how to verify a download.

## 0.1.23

* PrestaShop, Drupal, Joomla, Moodle and Laravel in the last 8 languages of the WordPress version: Bengali, Persian, Malay, Swahili, Tamil, Thai, Tagalog and Urdu. All 27 languages now ship for every CMS (28 with English; the Spanish variants of WordPress share one Spanish).

## 0.1.22

* PrestaShop, Drupal, Joomla, Moodle and Laravel in 10 more languages: Dutch, Portuguese (Portugal), Catalan, Polish, Turkish, Indonesian, Ukrainian, Vietnamese, Korean and Hindi (20 with English). The last 8 of the WordPress version follow.

## 0.1.21

* PrestaShop, Drupal, Joomla, Moodle and Laravel in 9 more languages besides English: Spanish (now complete), French, German, Italian, Portuguese (Brazil), Russian, Chinese (Simplified), Japanese and Arabic. One source per language (i18n/<lang>.json) feeds every package in its own format (Joomla INI, Moodle lang, PrestaShop XLIFF, Drupal .po imported by the locale module, Laravel lang), and bin/i18n-build.php check makes sure no placeholder or HTML is lost. Only complete languages ship; the other 30 languages of the WordPress version follow.

## 0.1.20

* CrowdSec, both ways (server edition and Docker add-on). In: Draco is a bouncer of the CrowdSec Local API, and its bans on addresses and ranges become Draco blocks (they may read, not post or log in), copied at most once a minute so no visitor waits; lifting a ban in CrowdSec lifts it in Draco, and administrators' addresses are never imported. Out: with crowdsec_log = 1 Draco writes its attempts as JSON lines, and the parser and scenario shipped in crowdsec/ turn 5 attacks in a short while into a CrowdSec ban for its other bouncers (firewall, nginx…). New command: draco crowdsec [sync].
* CI: tested against a real CrowdSec (Local API and agent).

## 0.1.19

* Tested in front of real applications that have no Draco plugin: MediaWiki 1.43 and TYPO3 13 run with the Docker add-on, and CI checks every change against both. The checks: the app works, log mode changes nothing for it, attacks get Draco's 403 without naming the rule, a blocked address can still read but not use the login page, a review request lets it back in, draco test answers, and draco disable gives everything back to the app.

## 0.1.18

* Docker: Draco Insomnis as an add-on for PHP containers (ghcr.io/fermatacordis-create/draco-insomnis). It works inside your image, with two Dockerfile lines (COPY --from and install-docker.sh, first settings from DRACO_* variables), or without rebuilding: a service fills a volume that the app mounts and loads through PHP_INI_SCAN_DIR, and upgrades keep the settings and the evidence. Works with images built on the official PHP ones (WordPress, Drupal, Joomla, MediaWiki, Nextcloud…). The draco command finds the container's PHP and reloads Apache or PHP-FPM there.
* CI: both Docker modes are tested end to end (php:8.3-apache and php:8.2-apache).

## 0.1.17

* Draco Insomnis Server for RHEL, AlmaLinux, Rocky and Fedora: an .rpm next to the .deb, with the SELinux label that lets PHP-FPM and Apache write their evidence folder (httpd_sys_rw_content_t) and nothing else. Tested end to end on AlmaLinux 9 with PHP 8.0 and 8.3 behind httpd.
* Fix: on a PHP without mbstring (the default on RHEL and AlmaLinux), a review request from the block page was lost. The shared engines no longer need mbstring.
* The packages name a maintainer address: draco@opnv.systems.

## 0.1.16

* New: Draco Insomnis Server, the firewall in front of every PHP site on a server, whatever it runs (MediaWiki, TYPO3, Magento, phpBB, Nextcloud, your own code…), without a plugin per site. It loads before every PHP script (auto_prepend_file) with the same engines as the plugins: firewall rules, block list with ranges, country filter, anti-copy pace limit, security headers and the review request on the block page. A .deb for Debian and Ubuntu and a .tar.gz with install.sh for any Linux with PHP 8.0+; the "draco" command (enable, status, set, events, evidence, block, reviews, test, cleanup); settings in /etc/draco-insomnis/draco.ini with per-site sections; evidence in SQLite, one folder per PHP user; a daily systemd timer. Off until "draco enable", the firewall starts in "log", and any error of Draco itself lets the request through.
* CI: the package is installed and tested end to end on Ubuntu 24.04 with nginx and PHP-FPM and on Ubuntu 22.04 with Apache and mod_php, then removed and purged.

## 0.1.15

* PrestaShop, Drupal, Joomla, Moodle and Laravel catch up with WordPress (parity 3): password rules, both off by default. A minimum length (8 to 64 characters) and refusing passwords found in known data breaches, asked to Have I Been Pwned with k-anonymity: only 5 characters of the password's SHA-1 leave the site, never the password, and if the service does not answer in 3 seconds the password is accepted. Applied when an account is created or a password is changed: Drupal (sign-up and account forms), Joomla (every user save, next to the rules in Users: Options), Moodle (through its password policy, while "Password policy" is on), PrestaShop (sign-up, "Your personal information" and the reset link) and Laravel (the DracoPassword rule or 'draco_password' in validation, with DRACO_PWD_MIN and DRACO_PWD_BREACHED).
* One shared engine for the rules (Core\Passwords).
* Still WordPress only, for a next version: the 39 languages.

## 0.1.14

* Security fix for every version since 0.1.9: the review form on the block page carried the name of the rule that matched (for example "sqli") in a hidden field, and the block page must never say what matched. The rule now travels sealed with the site's secret.
* PrestaShop, Drupal, Joomla, Moodle and Laravel catch up with WordPress (parity 2): a person stopped by the firewall can ask for a review from the block page (signed form, trap field, 3 a day per address, 50 a day per site; the owner gets one e-mail an hour at most and Draco never writes to the person); the owner lets them through for 24 hours, 7 days, 30 days or forever, denies, or marks an attacker. "Test the firewall" sends a harmless attack-shaped request to the site and says what happened, without logging it. A 7-day summary of what the firewall stopped. In Laravel, as Artisan commands: draco:reviews, draco:test and the summary in draco:status.
* Still WordPress only, for the next versions: password rules (0.1.15) and the 39 languages (0.1.16).

## 0.1.13

* PrestaShop, Drupal, Joomla, Moodle and Laravel catch up with WordPress (parity 1): country filter (same local DB-IP Lite list, downloaded when the filter is switched on and refreshed by each CMS's daily task), blocks for ranges and "Forever", a form to block an address or range by hand, and security headers. All off by default.
* One request path for every CMS (Core\Gatekeeper): exemptions, block list, country, firewall rules and pace limit in the same order everywhere.
* CI: every change is tested end to end in a fresh install of Drupal 10.3 and 11, Joomla 5 and 6, PrestaShop 8 and 9 and Moodle 4.5 and 5.3, besides WordPress and Laravel.
* Still WordPress only, for a later version: review requests from the block page, the firewall test button and summary, and password rules.

## 0.1.12

* Ten more languages, chosen for the countries where cheap hosting and unpatched sites are most common: Vietnamese, Bengali, Urdu, Persian, Filipino, Thai, Ukrainian, Swahili, Malay and Tamil (39 locales in all). Native speakers: corrections are very welcome.

## 0.1.11

* Passwords (off by default): a minimum length, and refusing passwords that appear in known data breaches. The check asks Have I Been Pwned with only the first 5 characters of the password's SHA-1 (k-anonymity, padded answer): the password never leaves the site, and if the service does not answer in 3 seconds the password is accepted. At login a breached password is not refused; the person is told on the dashboard to change it. Applied in the profile, the password reset and the WooCommerce sign-up.
* Security headers for public pages (off by default): X-Content-Type-Options, X-Frame-Options, Referrer-Policy and Permissions-Policy, never twice if the server or another plugin already sends one. HSTS separately, only over HTTPS, 6 months.

## 0.1.10

* Firewall: country filter, off by default. Refuse the countries listed or allow only those, for logging in, signing up and forms (recommended) or for the whole site, and "Log only" first. Administrators, people let through after a review, search engines verified by DNS and addresses without a country are never filtered, and a country never puts an address on the block list. The country list is DB-IP Lite (CC BY 4.0), rebuilt monthly by Draco's own GitHub workflow; the site downloads it only while the filter is on, checks its SHA-256 and looks addresses up locally, without sending them anywhere.

## 0.1.9

* Firewall: people it stops can ask for a review from the block page (e-mail and what they were doing). The form is signed, has a trap field and a limit per address and per day; the owner gets one notice an hour at most, and lets them through for 24 hours, 7 days, 30 days or for good, denies, or marks the address as an attacker. Draco never writes to the person who asks.
* Firewall: "Test the firewall" button. It sends a harmless attack-shaped request to the site and says whether it was blocked, only logged, or stopped earlier by the hosting. It is not logged or counted.
* Firewall: summary of the last 7 days (what it stopped and the busiest addresses).
* Block list: ranges (CIDR, no wider than /16 for IPv4 or /32 for IPv6) and "Forever". Never a range that holds an administrator's address or your own.
* For now these are in the WordPress plugin; the other CMS get them once their tests run in CI.

## 0.1.8

* With no "Trusted proxies" listed, the front servers of a hosting on carrier-grade NAT (100.64.0.0/10) or link-local addresses (169.254.0.0/16, fe80::/10) are trusted too, like private networks. Sites that chose X-Forwarded-For behind such a front server keep seeing the real visitor address after 0.1.7.

## 0.1.7

* Security: the visitor address is read from a proxy header (Cloudflare or X-Forwarded-For) only when the connection really comes from that proxy: Cloudflare's own ranges, or the new "Trusted proxies" list (empty = this server and private networks). Before, anyone could send the header straight to the site and pose as another address, even an administrator's, which is never inspected by the firewall. X-Forwarded-For is now read from the right, skipping trusted proxies, because whatever is on the left was written by the visitor. The settings screens warn when the header is being ignored. Same fix on PrestaShop, Drupal, Joomla, Moodle and Laravel (DRACO_TRUSTED_PROXIES).
* Security: every WordPress counter (two-step login codes, failed logins, account recovery, confirmation e-mails, firewall hits, anti-copy pace) now adds up in one database statement, in a new table. Requests sent at the same moment can no longer all read the same count and get more tries than allowed.
* Firewall: values encoded twice (%2527) are also inspected once decoded again.

## 0.1.6

* One release, one package per CMS at the same version: WordPress, PrestaShop, Drupal, Joomla, Moodle and Laravel, all on the shared engines (src/Core).
* The WordPress package is now named draco-insomnis-wordpress-<version>.zip, like the others. The plugin folder inside is still draco-insomnis, so updates keep working.

## 0.1.5

* When Draco is bundled inside another plugin, that plugin can place it in its own menu as a single entry (filter `draco_insomnis_menu_parent`); the module screens are reached through Draco's tabs. The standalone plugin always keeps its own menu.

## 0.1.4

* New look for every screen: a header with the module tabs and their state, cards, status labels, switches, mode choosers and clearer tables. Works on phones too.
* New Overview screen: what each module is doing, the numbers of the last 7 days and a checklist of what makes the biggest difference.
* The anti-bot shield moved to its own tab (admin.php?page=draco-insomnis-shield); Draco Insomnis now opens on the Overview.
* Translated into all 29 languages.

## 0.1.3

* New: Anti-copy. Closes anonymous reads of the content API (/wp-json/wp/v2/), with an allow list, and limits the pace of pages per minute per address and per network with a 429. Search engines verified by reverse DNS (Google, Bing, Apple, Yandex) are never limited. Off by default, with a log-only mode.
* Uninstall also removes the marks of accounts that were waiting for confirmation.

## 0.1.2

* Firewall: also catches a UNION SELECT of a single column (`1' union select user_pass from wp_users`), without flagging sentences like "European Union select committee".
* Firewall: its 403 page no longer triggers WordPress's "translation loaded too early" notice.
* Integration and HTTP tests in a real WordPress, run on every change (GitHub Actions).

## 0.1.1

* Works when bundled inside another plugin (OPNV-WP): the daily cleanup is scheduled on load, not only on activation.
* If two copies are present (standalone and bundled), only the first one runs.
* New filter `draco_insomnis_other_sender` for plugins that hand their mail over to Draco.

## 0.1.0

* First version: anti-bot shield for sign-ups, site mail (SMTP), and e-mail confirmation of forms, comments and new accounts, two-step login by e-mail, and firewall.
