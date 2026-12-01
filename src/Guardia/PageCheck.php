<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

defined('ABSPATH') || exit;

/**
 * The home page and the newest post as a visitor gets them (docs/adr/0011): no cookies, a browser's
 * name, coming from a search engine. Injected code often hides from logged-in administrators, so the
 * page is asked for here instead of being read from the database.
 *
 * Found: each other site the pages load code from («src:<host>»), code in the page that builds its own
 * code («inject:<rule>», the rules of Inject), and the marks of ClickFix («clickfix:<mark>»), in the
 * pages or in the code they load from other sites (at most 10 files, 1 MB each). The answers are read
 * here and nothing of them is kept but these findings.
 */
final class PageCheck
{
    private const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

    /**
     * @param array<string, array{fp: string, danger?: bool}> $items
     * @param array<string, string> $labels
     * @return string '' or why the pages could not be read (the kind is then partial)
     */
    public static function run(array &$items, array &$labels): string
    {
        $own = array_values(array_unique(array_filter([
            strtolower((string) wp_parse_url(home_url('/'), PHP_URL_HOST)),
            strtolower((string) wp_parse_url(site_url('/'), PHP_URL_HOST)),
        ])));
        $pages = [home_url('/') => __('home page', 'draco-insomnis')];
        $newest = get_posts(['numberposts' => 1, 'post_status' => 'publish', 'post_type' => 'post', 'fields' => 'ids']);
        if ($newest !== []) {
            $pages[(string) get_permalink((int) $newest[0])] = __('newest post', 'draco-insomnis');
        }
        $read = 0;
        $scripts = [];
        foreach ($pages as $url => $where) {
            $html = self::fetch($url, true);
            if ($html === null) {
                continue;
            }
            $read++;
            foreach (PageScripts::external($html, $own) as $s) {
                $scripts[$s['url']] = $s['host'];
                $id = Diff::PAGE . '|src:' . $s['host'];
                $items[$id] = ['fp' => '', 'danger' => false];
                /* translators: %s: where, such as «home page» */
                $labels[$id] ??= $s['host'] . ' · ' . sprintf(__('code loaded by the %s from this site', 'draco-insomnis'), $where);
            }
            $hits = Inject::find($html);
            foreach (Inject::rules($hits) as $rule) {
                $mine = array_values(array_filter($hits, static fn (array $h): bool => $h['rule'] === $rule));
                $id = Diff::PAGE . '|inject:' . $rule;
                $items[$id] = ['fp' => substr(Inject::fingerprint($mine), 0, 48), 'danger' => true];
                /* translators: 1: rule, such as «eval», 2: where, such as «home page» */
                $labels[$id] ??= sprintf(__('%1$s · code in the %2$s that builds its own code (look at the page source)', 'draco-insomnis'), $rule, $where);
            }
            self::marks(PageScripts::clickfix($html), $where, $items, $labels);
        }
        if ($read === 0) {
            return __('the site could not be reached from itself (loopback requests are refused).', 'draco-insomnis');
        }
        foreach (array_slice($scripts, 0, PageScripts::MAX_SCRIPTS, true) as $url => $host) {
            $js = self::fetch($url, false);
            if ($js !== null) {
                self::marks(PageScripts::clickfix($js), $host, $items, $labels);
            }
        }

        return '';
    }

    /**
     * @param list<string> $marks
     * @param array<string, array{fp: string, danger?: bool}> $items
     * @param array<string, string> $labels
     */
    private static function marks(array $marks, string $where, array &$items, array &$labels): void
    {
        $texts = [
            PageScripts::CLIPBOARD => __('copies a command line (PowerShell, mshta, cmd…) to the visitor\'s clipboard', 'draco-insomnis'),
            PageScripts::RUN_BOX => __('tells the visitor to press Win+R and paste, next to a «verify you are human» text', 'draco-insomnis'),
            PageScripts::BLOCKCHAIN => __('asks a public blockchain node for more code (EtherHiding)', 'draco-insomnis'),
        ];
        foreach ($marks as $mark) {
            $id = Diff::PAGE . '|clickfix:' . $mark;
            $items[$id] = ['fp' => '', 'danger' => true];
            $labels[$id] ??= 'ClickFix · ' . ($texts[$mark] ?? $mark) . ' · ' . $where;
        }
    }

    /** A page or script as a visitor gets it; null when it could not be read. */
    private static function fetch(string $url, bool $own): ?string
    {
        $headers = ['Referer' => 'https://www.google.com/', 'Accept-Language' => 'en,es;q=0.8', 'Cache-Control' => 'no-cache'];
        if ($own) {
            // Draco's own firewall and pace limit let its checks through without counting them (docs/adr/0005).
            $headers[ExposureCheck::HEADER] = ExposureCheck::token(time());
        }
        $args = ['timeout' => 10, 'redirection' => 3, 'limit_response_size' => PageScripts::MAX_BYTES, 'user-agent' => self::UA, 'headers' => $headers];
        // The site's own pages may use a certificate the server itself does not trust; other sites must not.
        $res = $own ? wp_remote_get($url, $args + ['sslverify' => false]) : wp_safe_remote_get($url, $args);
        if (is_wp_error($res) || (int) wp_remote_retrieve_response_code($res) !== 200) {
            return null;
        }

        return substr((string) wp_remote_retrieve_body($res), 0, PageScripts::MAX_BYTES);
    }
}
