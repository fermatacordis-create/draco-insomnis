# ADR 0011 — Theme files, the pages as a visitor gets them, and every action on several findings

> Editorial note: this module was approved under the name «Guardia». Since ADR 0016 its current name is «Vigía».

- **Status:** implemented in 0.3.2, 2026-12-01 (#168; translations in the release). Accepted by the owner on 2026-12-01 («C and A, go»), after asking whether Draco acts against a WordPress infected with ClickFix. In the same request the owner asked for every row action to be offered for several marked rows, as WordPress does, with the bar also below each table.
- **Scope:** Draco Insomnis for WordPress (Integrity), standalone and bundled in OPNV WP.

## Context

ClickFix is a fake «verify you are human» box injected into hacked sites. It copies a command to the visitor's clipboard and tells them to paste it into Windows' Run box (Win+R) or a terminal. The command installs malware on the visitor's computer; the server only carries the lure.

The lure usually gets in with a stolen administrator password, and it is hidden in one of these places:
- a fake plugin;
- the theme's files (`functions.php`, `header.php`, the HTML templates of block themes);
- settings of «code in the header and footer» plugins;
- a script loaded from another site. Some variants load their next stage from a public blockchain node: EtherHiding.

Before this change, Integrity already:
- compared core and plugin files with wordpress.org;
- watched administrators, plugins, must-use plugins, drop-ins, uploads and tasks;
- found code injected into posts and widgets.

Two of those hiding places were not covered: the theme, and anything that is only visible in the page a visitor receives.

## Decision

### A. Theme files (`theme_file`)

- **Which themes:** the active theme and its parent.
- **Themes on wordpress.org:**
  - wordpress.org publishes no checksums for themes, only the ZIP of each release. Draco downloads that ZIP once per release (`downloads.wordpress.org/theme/<slug>.<version>.zip`).
  - It keeps the SHA-256 of each file on disk (`uploads/draco-insomnis/theme-<slug>@<version>.json`); «not on wordpress.org» is kept for a week.
  - Only the slug and the version are sent.
- **What is compared:** PHP, JavaScript, `.htaccess` and HTML templates. Block themes keep their templates in `.html`, and those templates can carry a `<script>`.
  - A file whose content differs from the release is «modified»: high.
  - A PHP file the release does not have is «extra»: medium, or high with dangerous calls.
  - A modified file can be replaced with the copy in the release's ZIP. The modified file is kept in quarantine and can be put back.
- **Themes that are not on wordpress.org** (premium, made for the site, child themes): their code files are watched by their own content (`own:`).
  - A change after the baseline is a finding.
  - When the theme's version changes, its files are its new baseline: recorded, not alerted, unless a file holds dangerous calls. Otherwise every update would raise one alarm per file.

### C. The pages as a visitor gets them (`page`)

Injected code often hides from logged-in administrators, so the database is not enough.

- **What is read:** the home page and the newest post, asked by the site itself:
  - no cookies;
  - a browser's name and a search engine as referrer;
  - Guardia's signed header, so Draco's own firewall and pace limit do not count the request.
- **Findings:**
  - `src:<host>`: each other site the pages load code from. A new one after the baseline is medium.
  - `inject:<rule>`: code in the page that builds its own code, using the rules of the post and widget check.
  - `clickfix:<mark>`: high. Three marks, each rare on ordinary sites:
    - code that writes to the clipboard **and** carries a command line (PowerShell, mshta, cmd /c…);
    - text that says to press Win+R (or open a terminal) **and** to paste, next to «verify you are human» wording, in English or Spanish;
    - code that asks a blockchain node (`eth_call` to BNB Chain and similar) for more code.
- **What the scripts are checked for:** up to 10 scripts from other sites, 1 MB each, are read for the same marks, with `wp_safe_remote_get`.
- **What is kept:** only the findings.
- **What can be done:** these findings can only be marked as expected. The fix is wherever the code comes from, and the other findings of the same scan usually point there: a modified theme file, an extra plugin, injected database content.

### Every option and post meta (`db`)

Added the same day, also with the owner's GO, as points 1 and 2 of the next steps.

The database check read posts and the text and HTML widgets. It now also reads every other option and every post meta whose value holds `<script`, `<iframe`, `clipboard` or `eth_call` (500 of each at most, pre-selected in SQL). That covers:
- «code in the header and footer» plugins;
- theme settings;
- Elementor's custom code;
- builders' page data.

Posts are also read when they hold code without a `<script>` tag (WPCode keeps its snippets as posts).

- **What counts as a finding:** a value with fragments Inject takes out can be cleaned as before; the previous value is kept in quarantine and can be put back. A value with only ClickFix marks (`marks:…`) can be marked as expected.
- **What is never read or written:** transients, Draco's own options, WordPress' own lists (`active_plugins`, `cron`, `rewrite_rules`, roles…) and the site's address.
- **Sites updated from an older Draco:** the first wide scan on a site that already has a baseline is part of that baseline, not news.

### A new administrator, at once

When an account becomes an administrator (or a super admin), Draco does not wait for the next scan, which can be 12 hours away. It e-mails Guardia's usual addresses at once:
- who the account is;
- who did it: a logged-in user, WP-CLI, a scheduled task, or code with nobody logged in;
- from which address.

It is sent under the same switch as the scan e-mails, at most once per account in 10 minutes and 20 a day. It changes nothing; the rights can be removed from Integrity.

### Several findings at once

Every row action that needs no e-mail code and no choice per item can be applied to several marked rows, as in WordPress' own lists:
- **What it adds:**
  - removing injected code;
  - fix and undo, and block and lift for what the site shows to the web;
  - deactivating and activating plugins;
  - unscheduling and rescheduling tasks;
  - removing and giving back administrator rights. Removing is left out while another administrator has to approve it.
- **The tables:**
  - **Baseline and Findings:** the bar is above **and** below each table, and «Mark all» is in its header and its footer. Either bar applies to the marked rows.
  - **Switched off by Guardia:** it gets the same boxes and bars.
  - **Quarantine:** «Put back» for several files.
  - **Plugin shield:** the mode for several plugins.
- **What is left out:** deleting for good. It still needs the downloaded copy and a code, one file at a time.
- **Checks:** each marked row goes through the same checks as its own button, and the panel says on how many the action was done and which could not be.

## Consequences

- **What a scan now catches:** a ClickFix lure in the theme, in the page or in a script it loads, and a theme changed by an intruder.
- **What it does not catch:**
  - a lure shown only to some visitors, by country, by device or on the first visit. The pages are read from the server, once per scan;
  - a lure loaded from a site the page already used at the baseline, when the loaded code has none of the marks.
- **What is sent out:**
  - theme ZIPs: only slug and version;
  - requests to the sites whose scripts the pages load: the server's address and a browser's name.

  Both go into the readme's list of external services in the release.
