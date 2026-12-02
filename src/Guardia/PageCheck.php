<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

defined('ABSPATH') || exit;

/**
 * The home page and the newest post as a visitor gets them (docs/adr/0011): no cookies, a browser's
 * name, coming from a search engine. Injected code often hides from logged-in administrators, so the
 * page is asked for here instead of being read from the database.
 *
 * Each page is read as three devices (docs/adr/0012): a Windows computer, a Mac and a phone, because
 * some lures are only shown to one of them. The reads go one at a time, inside the scan's time budget.
 *
 * Found: each other site the pages load code from («src:<host>»), code in the page that builds its own
 * code («inject:<rule>», the rules of Inject), and the marks of ClickFix («clickfix:<mark>»), in the
 * pages or in the code they load from other sites (at most 10 files, 1 MB each). What is seen by only
 * some devices says so in its label; the ids do not change. The answers are read here and nothing of
 * them is kept but these findings and the other sites' names (ThirdParties).
 */
final class PageCheck
{
    /** @var array<string, string> device => the browser's name it sends */
    public const DEVICES = [
        'windows' => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
        'mac' => 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15',
        'phone' => 'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36',
    ];

    /**
     * What one scan will read, kept in the scan's job between requests.
     *
     * @return array<string, mixed>
     */
    public static function start(): array
    {
        $pages = [home_url('/') => 'home'];
        $newest = get_posts(['numberposts' => 1, 'post_status' => 'publish', 'post_type' => 'post', 'fields' => 'ids']);
        if ($newest !== []) {
            $pages[(string) get_permalink((int) $newest[0])] = 'post';
        }
        $reads = [];
        foreach ($pages as $url => $where) {
            foreach (array_keys(self::DEVICES) as $device) {
                $reads[] = ['url' => (string) $url, 'where' => $where, 'device' => $device];
            }
        }

        return ['reads' => $reads, 'i' => 0, 'ok' => 0, 'scripts' => [], 'j' => 0, 'src' => [], 'inject' => [], 'marks' => [], 'third' => []];
    }

    /**
     * Reads until $deadline (microtime). Null while there is more to read; then '' or why the pages could
     * not be read (the kind is then partial). The findings are added when it is done.
     *
     * @param array<string, mixed> $st what start() returned, as left by the last call
     * @param array<string, array{fp: string, danger?: bool}> $items
     * @param array<string, string> $labels
     */
    public static function step(array &$st, array &$items, array &$labels, float $deadline): ?string
    {
        $own = self::own();
        while ($st['i'] < count($st['reads'])) {
            if (microtime(true) > $deadline) {
                return null;
            }
            $r = $st['reads'][$st['i']++];
            $html = self::fetch((string) $r['url'], true, self::DEVICES[$r['device']] ?? self::DEVICES['windows']);
            if ($html === null) {
                continue;
            }
            $st['ok']++;
            self::readPage($st, $html, (string) $r['where'], (string) $r['device'], $own);
        }
        if ($st['ok'] === 0) {
            return __('the site could not be reached from itself (loopback requests are refused).', 'draco-insomnis');
        }
        $scripts = array_slice($st['scripts'], 0, PageScripts::MAX_SCRIPTS, true);
        $urls = array_keys($scripts);
        while ($st['j'] < count($urls)) {
            if (microtime(true) > $deadline) {
                return null;
            }
            $url = (string) $urls[$st['j']++];
            $js = self::fetch($url, false, self::DEVICES['windows']);
            if ($js !== null) {
                foreach (PageScripts::clickfix($js) as $mark) {
                    self::note($st['marks'], $mark, (string) $scripts[$url]['host'], (array) $scripts[$url]['dev']);
                }
            }
        }
        self::findings($st, $items, $labels);

        return '';
    }

    /**
     * The findings of the whole read (also used by the tests).
     *
     * @param array<string, mixed> $st
     * @param array<string, array{fp: string, danger?: bool}> $items
     * @param array<string, string> $labels
     */
    public static function findings(array $st, array &$items, array &$labels): void
    {
        foreach ((array) $st['src'] as $host => $s) {
            $id = Diff::PAGE . '|src:' . $host;
            $items[$id] = ['fp' => '', 'danger' => false];
            /* translators: %s: where, such as «home page» */
            $labels[$id] = $host . ' · ' . sprintf(__('code loaded by the %s from this site', 'draco-insomnis'), self::whereLabel((string) $s['where'])) . self::onlyFor((array) $s['dev']);
        }
        foreach ((array) $st['inject'] as $rule => $s) {
            $id = Diff::PAGE . '|inject:' . $rule;
            $items[$id] = ['fp' => (string) $s['fp'], 'danger' => true];
            /* translators: 1: rule, such as «eval», 2: where, such as «home page» */
            $labels[$id] = sprintf(__('%1$s · code in the %2$s that builds its own code (look at the page source)', 'draco-insomnis'), $rule, self::whereLabel((string) $s['where'])) . self::onlyFor((array) $s['dev']);
        }
        $texts = [
            PageScripts::CLIPBOARD => __('copies a command line (PowerShell, mshta, cmd…) to the visitor\'s clipboard', 'draco-insomnis'),
            PageScripts::RUN_BOX => __('tells the visitor to press Win+R and paste, next to a «verify you are human» text', 'draco-insomnis'),
            PageScripts::BLOCKCHAIN => __('asks a public blockchain node for more code (EtherHiding)', 'draco-insomnis'),
        ];
        foreach ((array) $st['marks'] as $mark => $s) {
            $id = Diff::PAGE . '|clickfix:' . $mark;
            $items[$id] = ['fp' => '', 'danger' => true];
            $labels[$id] = 'ClickFix · ' . ($texts[$mark] ?? $mark) . ' · ' . self::whereLabel((string) $s['where']) . self::onlyFor((array) $s['dev']);
        }
    }

    /**
     * One page as one device got it.
     *
     * @param array<string, mixed> $st
     * @param list<string> $own
     */
    public static function readPage(array &$st, string $html, string $where, string $device, array $own): void
    {
        foreach (PageScripts::external($html, $own) as $s) {
            self::note($st['src'], $s['host'], $where, [$device]);
            $st['scripts'][$s['url']] ??= ['host' => $s['host'], 'dev' => []];
            $st['scripts'][$s['url']]['dev'] = array_values(array_unique(array_merge($st['scripts'][$s['url']]['dev'], [$device])));
        }
        $hits = Inject::find($html);
        foreach (Inject::rules($hits) as $rule) {
            $mine = array_values(array_filter($hits, static fn (array $h): bool => $h['rule'] === $rule));
            self::note($st['inject'], $rule, $where, [$device]);
            $st['inject'][$rule]['fp'] ??= substr(Inject::fingerprint($mine), 0, 48);
        }
        foreach (PageScripts::clickfix($html) as $mark) {
            self::note($st['marks'], $mark, $where, [$device]);
        }
        foreach (PageScripts::thirdParties($html, $own) as $host => $kinds) {
            $st['third'][$host] = array_values(array_unique(array_merge((array) ($st['third'][$host] ?? []), $kinds)));
        }
    }

    /**
     * @param array<string, array{where: string, dev: list<string>}> $list
     * @param list<string> $devices
     */
    private static function note(array &$list, string $key, string $where, array $devices): void
    {
        $list[$key] ??= ['where' => $where, 'dev' => []];
        $list[$key]['dev'] = array_values(array_unique(array_merge($list[$key]['dev'], $devices)));
    }

    /** « · only for: phone» when not every device saw it; '' otherwise. @param list<string> $devices */
    public static function onlyFor(array $devices): string
    {
        if ($devices === [] || count(array_intersect(array_keys(self::DEVICES), $devices)) === count(self::DEVICES)) {
            return '';
        }
        $names = ['windows' => __('Windows computer', 'draco-insomnis'), 'mac' => __('Mac', 'draco-insomnis'), 'phone' => __('phone', 'draco-insomnis')];
        $shown = array_map(static fn (string $d): string => $names[$d] ?? $d, array_values(array_intersect(array_keys(self::DEVICES), $devices)));

        /* translators: %s: devices, such as «phone» or «Windows computer, Mac» */
        return ' · ' . sprintf(__('only for: %s', 'draco-insomnis'), implode(', ', $shown));
    }

    private static function whereLabel(string $where): string
    {
        return match ($where) {
            'home' => __('home page', 'draco-insomnis'),
            'post' => __('newest post', 'draco-insomnis'),
            default => $where, // a script's host
        };
    }

    /** @return list<string> the site's own host names */
    public static function own(): array
    {
        return array_values(array_unique(array_filter([
            strtolower((string) wp_parse_url(home_url('/'), PHP_URL_HOST)),
            strtolower((string) wp_parse_url(site_url('/'), PHP_URL_HOST)),
        ])));
    }

    /** A page or script as a visitor gets it; null when it could not be read. */
    private static function fetch(string $url, bool $own, string $ua): ?string
    {
        $headers = ['Referer' => 'https://www.google.com/', 'Accept-Language' => 'en,es;q=0.8', 'Cache-Control' => 'no-cache'];
        if ($own) {
            // Draco's own firewall and pace limit let its checks through without counting them (docs/adr/0005).
            $headers[ExposureCheck::HEADER] = ExposureCheck::token(time());
        }
        $args = ['timeout' => 10, 'redirection' => 3, 'limit_response_size' => PageScripts::MAX_BYTES, 'user-agent' => $ua, 'headers' => $headers];
        // The site's own pages may use a certificate the server itself does not trust; other sites must not.
        $res = $own ? wp_remote_get($url, $args + ['sslverify' => false]) : wp_safe_remote_get($url, $args);
        if (is_wp_error($res) || (int) wp_remote_retrieve_response_code($res) !== 200) {
            return null;
        }

        return substr((string) wp_remote_retrieve_body($res), 0, PageScripts::MAX_BYTES);
    }
}
