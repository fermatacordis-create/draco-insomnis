# ADR 0007 — Link feeds behind one interface, and TweetFeed as the third list

- **Status:** implemented in 0.2.5, 2026-11-30 (#151; translations in the release); accepted by the owner the same day, who chose the source and the action
- **Scope:** Draco Insomnis for WordPress (standalone and bundled in OPNV WP)
- **Follows:** ADR 0001 §1 (link checking becomes provider-based). The plan of 2026-11-29 said to separate the lists «when a third one comes in»; this is that step.

## Context

PhishTank and URLhaus were written directly into `Gate\LinkCheck` and into the screen: two option sets, two update functions, two cards with their own copy of the status lines, and result codes per list. A third list would have meant a third copy of each.

## Candidates checked on 2026-11-30

| Source | Terms | Measured | Decision |
|---|---|---|---|
| TweetFeed (`api.tweetfeed.live/v1/blocklist/urls.txt`) | CC0 1.0; the page says «commercial use allowed»; no key | 2,755 full URLs (30 days), 87 KB; phishing, malware, ClickFix; 96 % of its hosts are not in PhishTank | **Taken**, everywhere |
| TweetFeed, corroborated subset | Same | 366 URLs, 10 KB | Too small to be worth a list of its own |
| phishunt.io | CC0 on its own pages | 851 URLs | **Rejected**: it mixes data from Google Safe Browsing and OpenPhish, whose terms forbid commercial use. A CC0 notice from whoever copies the data does not change the terms of the data. |
| PhishStats | Licence for «security research, threat intelligence»; CSV deprecated | — | Rejected: commercial use not granted |
| CERT Polska warning list | No licence for reuse found | — | Rejected for now |
| StopForumSpam toxic domains | No licence statement found | — | Rejected for now |

TweetFeed's own terms say entries are OSINT and not verified («false positives happen»). That is the reason for the second decision below.

## Decision

1. **One interface.** `Gate\Feeds\LinkFeed` holds what differs between lists:
   - its id and name;
   - where its terms let it run (`allowedHere`);
   - whether its entries are `verified`;
   - whether a front-page entry stands for the whole host (`rootIsHost`);
   - its options;
   - how to download it.

   `LinkCheck` does everything else the same way for all lists: the index, the look-up, the state, staleness and the logging. On the screen, the status lines, «Download the list now» and the result notices are shared too. Only URLhaus keeps its own form, because of its key and the owner's confirmation.
2. **Verified lists stop; lists that are not verified warn.**
   - **Verified lists (URLhaus, PhishTank).** Behaviour as before: the comment goes to spam, and the contact message is not delivered.
   - **TweetFeed.** The comment waits for moderation. The contact message is delivered with one warning line at the top, which names the list and gives the link defanged (`hxxp://…[.]tld`). If the message is held for confirmation and sent again later, it still carries only one warning.
   - **Order.** Verified lists are always looked at first. A link that both kinds have is stopped.
   - **Log.** These hits are logged as `doubtful` (score 60), not `bot`.
3. **TweetFeed runs everywhere**, OPNV included (CC0). It is off by default, like PhishTank. Like the other lists it is downloaded twice a day; nothing a visitor writes is sent anywhere.
4. Shared services gained a few hosts seen in the lists (`app.smartsheet.com`, `pastebin.com`, `discord.com`, `discord.gg`; GitHub's raw-file host was left out because WordPress.org's Plugin Check reads any mention of it as loading code from outside). A front-page entry on these hosts never stands for the whole host.

## Fixed on the way

- **Uninstall.** It did not remove PhishTank's options and index. Now every list's options and index go.
- **Switching URLhaus off.** This cleared the twice-daily download for every list, so PhishTank stopped updating as well. The schedule is now cleared only when no list is left on. Switching a list off removes its index.
- **Stale list warning.** URLhaus now gets it too, not only PhishTank.

## Checked

- **Tests:**
  - Unit: 316 tests.
  - Integration: `LinkCheckTest` has 11 tests, two of them new. They cover TweetFeed's soft actions, «verified wins», the single warning, HTML messages and the interface.
- **Real Apache lab with Chromium** (`~/wporg-draco/clean/feedlab.sh`):
  - From the screen, TweetFeed downloaded 4,863 entries and PhishTank 51,840.
  - A comment with a TweetFeed link waits for moderation and is logged as `tweetfeed:comment doubtful`.
  - A contact message with a TweetFeed link is delivered with the warning; one without links is delivered unchanged.
  - Switching TweetFeed off removes its index and leaves PhishTank on.
  - No JavaScript errors and no PHP warnings.

## Not done

- **No public filter for third-party lists.** It would let any plugin feed links into a step that drops messages. It can be added later if a real need appears.
- **ThreatFox stays out** (ADR 0001): same terms as URLhaus, and its entries are mostly servers, not links people paste.
- **Texts in the 27 languages, readme and privacy page** go in the release PR, as for the earlier versions.
