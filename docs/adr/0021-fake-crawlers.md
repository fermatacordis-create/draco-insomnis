# ADR 0021 — Crawlers that are not who they say they are

- **Status:** proposed, 2026-12-18. Phase 1 implemented on `feat/fake-ai-bots`, not released.
- **Scope:** Draco Insomnis for WordPress (standalone and bundled in OPNV WP). The engine (`Core\BotLists`) is plain PHP, so the server edition and the other CMS plugins can use it in a later phase.
- **Follows:** the anti-copy pace limit (0.1.3, `Core\Pace`) and early protection (`Core\EarlyGuard`).

## Context

On 17 Dec 2026, between 06:12 and 06:28 (Madrid), the hosting provider put a captcha in front of a site in the owner's fleet, and then of the whole hosting account, for using too many processes. Its own notice said: 6,007 addresses sent 6,066 requests, one or two each; 6,023 of them ran PHP and 34 came from the cache. The provider's statistics for the same period put 75 % of the "AI traffic" on «ClaudeBot» (about 6,100 requests).

Two things follow:

1. **The pace limit could not see it.** It was on and blocking (120 pages a minute per address, 600 per network), but each address made one or two requests.
2. **The name proves nothing.** The provider counts by the name in the User-Agent. One or two requests from each of six thousand addresses looks more like a botnet borrowing a crawler's name than a company's crawler, but the access logs were not available to check.

The owner asked for a defence that never slows down people, with no captcha (theirs or a third party's), and that deals first with requests that pretend to be a legitimate AI agent.

## Decision

### Phase 1 (this change): check the name against the company's own list

1. Anthropic, OpenAI, Perplexity, Google, Bing and Apple publish the addresses their crawlers use, all in the same JSON shape (`creationTime`, `prefixes` with `ipv4Prefix` / `ipv6Prefix`). Each URL was checked by hand on 2026-12-18 against the company's own documentation (Anthropic: support article 8896518 links `claude.com/crawling/bots.json`). Google's four lists (common, special-case and two of user-triggered fetchers) count as one: a Google token is believed when the address is on any of them.
2. WordPress downloads the lists once a day, and a minute after the first activation. A list that fails to download keeps its last good copy. Each range is validated; nothing wider than /8 (IPv4) or /16 (IPv6) is accepted, so a broken or tampered file cannot whitelist the internet.
3. A request whose User-Agent claims one of those crawlers is:
   - **verified** when its address is on that company's list: it goes on as before;
   - **fake** when the list is fresh and the address is not on it: a 403 with the single word «Forbidden», no page, no CMS (in "Log only", it goes on and is noted);
   - **unknown** when the list is missing, empty or older than ten days: it goes on. A list that cannot be downloaded must never lock the real crawler out.
4. **Lists, not reverse DNS.** The check runs on every request that claims a crawler, before WordPress when early protection is on. A DNS lookup can hold a PHP worker for seconds, which is the very resource that ran out; comparing an address with a few hundred ranges costs microseconds. The existing reverse-DNS check (`Core\Crawler`, used by the pace limit) is left as it is.
5. **Where it runs.** With early protection on, inside `EarlyGuard::decide()`, before the firewall rules and independently of the firewall's own mode, with the lists written into the early configuration. Otherwise on `plugins_loaded` (priority 1), still before the theme and the page. People logged in, the addresses administrators used, cron and WP-CLI are never checked.
6. **Counting without the database.** A fake crawler adds one byte to a per-day file (`fake-bots-YYYYMMDD.cnt`), so the file size is the count. Only the first 20 of the day and then one in a hundred become a line in the firewall's list. Six thousand fake requests must not become six thousand database rows.
7. **Default: off; start with "Log only".** The lists come from six companies' sites, and Draco promises in its readme that every outside connection is off by default or started by an administrator ("External services" lists this one). Once on, "Log only" shows what would be refused before switching to "Block". The setting sits on the Anti-copy screen, with each list's size and download time and the count per day.

### Phase 2 (next): "too many requests" mode with a sum

When the site is overwhelmed (many different addresses asking for pages that are not cached, counted without the database), visitors without a pass and without a session get a short static page before the CMS loads: «We are receiving too many requests. To come in, answer this question», with a small sum written in figures and words. No JavaScript, no time limit, usable with the keyboard and a screen reader, translated. A right answer gives a signed pass for a few hours. Verified crawlers, logged-in people, payment callbacks, cron and the OPNV Mini PC link never see it. It switches itself off after an hour without overload. It is a cheap filter, not a lock: any AI agent can add 4 + 3; mass scrapers do not stop to answer, and the page costs the server nothing.

### Phase 3: the server edition and the other CMS plugins

The same engine in `server/` (before every PHP site on a server) and in the CMS plugins that have an early entry point.

## Consequences

- People never see anything new in phase 1: no browser calls itself a crawler.
- The real crawlers keep their access. The risk is a company adding addresses before publishing them: those requests would be refused until the next daily download. "Log only" first, and the ten-day rule, keep that risk small; the list of each company is shown with its date.
- A scraper that uses an ordinary browser's name is not caught by phase 1. That is what the pace limit and phase 2 are for.
- `robots.txt` stays the way to say what real crawlers may read and how fast; this only removes the impostors.
- Uninstalling removes the options, the counter files and the scheduled download.
