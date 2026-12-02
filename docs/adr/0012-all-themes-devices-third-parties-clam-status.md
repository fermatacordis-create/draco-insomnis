# ADR 0012 — Every theme, the page per device, third parties and ClamAV's state

- **Status:** implemented in 0.3.3, 2026-12-02 (#170; translations in the release). Accepted by the owner on 2026-12-02. They chose all four ideas left after ADR 0011 and added a fifth: marking themes that are not on wordpress.org as trusted.
- **Scope:** Draco Insomnis for WordPress (Integrity), standalone and bundled in OPNV WP.

## Context

ADR 0011 left these gaps:
- Integrity compares only the active theme and its parent. An installed theme that is switched off still has its PHP files on disk, and those files can be opened from the web. That makes them a common place for a back door.
- A theme that is not on wordpress.org (premium, made for the site) shows every code file in the baseline as «watched», and the site has no way to say «this one is mine».
- The pages are read with one browser, Chrome on Windows. ADR 0011 already said a lure shown only to some devices is missed.
- Nobody can see at a glance which other sites the pages load code from. Between scans, a new one is only seen at the next scan.
- ClamAV (ADR 0008) is switched on in `wp-config.php`. The site cannot tell whether it is running, how old its signatures are, or what it last found.

## Decision

### 1. Every installed theme

- **What is compared:** every theme in the themes folder, active or not, at most 30. Each is compared as in ADR 0011: with its release on wordpress.org, or watched by its own files.
- **Labels:** a switched-off theme is labelled «inactive».
- **Sites updated from 0.3.2:** the first scan that reads every theme on a site with a baseline takes the inactive themes as baseline, not news (`draco_guardia_themes_all_checked`). The active theme is not touched.

### 2. Trusting a theme that is not on wordpress.org

- **Where:** in the Scan card, each theme that is not on wordpress.org gets «Trust this theme».
- **What it does:**
  - records who trusted it, when, and at which version (`draco_guardia_trusted_themes`);
  - marks its current watched files as expected, one record entry each, as their own buttons do.
- **What it does not do:** stop watching. A trusted theme's files are still watched, and a change without a new version is still a finding. A trusted theme that is updated takes its new files as its baseline (as in ADR 0011) and keeps its trust.
- **Undo:** «Stop trusting» removes the trust. The files stay accepted until they change.

### 3. The pages as each kind of device gets them

- **Which browsers:** each page is read three times, as:
  - Chrome on Windows;
  - Safari on a Mac;
  - Chrome on an Android phone.

  ClickFix lures are shown to Windows and Mac. Some injections are shown only to phones.
- **What changes in the findings:** a host or mark seen by only some of them says so in its label (for example «only for: phone»). The finding ids do not change, so baselines stay valid.
- **Pacing:** the reads are done one at a time, inside the scan's time budget. A scheduled scan no longer makes six requests in one go.

### 4. Third parties and the report-only content policy

- **Inventory (always on):**
  - every scan records the other sites the pages load from (scripts, frames and style sheets), with first and last time seen;
  - an Integrity card lists them;
  - only the host name is kept, at most 200.
- **Report-only content policy (a switch, off by default):**
  - the public pages send `Content-Security-Policy-Report-Only` with the hosts already known for scripts, frames and connections. Visitors' browsers then report a host that is not on the list;
  - nothing is blocked, so nothing on the page changes;
  - the reports go to the site itself (`/?draco-csp-report=1`), through `report-uri` only. With `report-to`, Chromium switches to the Reporting API, which batches reports: in the lab it sent none in 80 seconds.
- **What a report keeps:** Draco reads only the host and the kind (script, frame, connection). Each report is at most 8 KB. It keeps at most 60 reports a minute per address, 600 an hour for the site and 200 hosts in all.
- **Why reports never become findings:** anybody can post one, so a reported host is only listed, as «reported by visitors' browsers». The scan is what reads the pages itself.
- **What it never touches:**
  - wp-admin and the login page;
  - a site whose server or another plugin already sends a content policy.

### 5. ClamAV's state

An Integrity card shows:
- the mode set in `wp-config.php` (off, record or block);
- whether clamd answers, and at which address;
- the engine version, and the version and date of its signatures, with a warning after 3 days;
- the last malware found and the last error, from the firewall's record.

It asks clamd only when the page is opened, and waits at most a second. Without clamd, which is normal on shared hosting, the card says so and shows the two lines that switch it on.

## Consequences

- **Newly caught:**
  - a back door in an inactive theme;
  - a lure served only to phones or to Macs;
  - a new third party between scans, when the policy is on.
- **Still not caught:**
  - a lure shown by country or on the first visit only;
  - a lure loaded from a host already on the list, when the loaded code has none of the marks.
- **What is sent out:** theme ZIPs for the inactive themes (only slug and version), and the same requests as before to the sites whose scripts the pages load. Reports come from visitors' browsers to the site itself and leave nothing outside. All of this goes into the readme in the release.
