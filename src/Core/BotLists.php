<?php

declare(strict_types=1);

namespace DracoInsomnis\Core;

/**
 * Crawlers that say who they are in the User-Agent, checked against the address lists their own companies
 * publish. Plain PHP, no CMS, no network: the CMS downloads the lists once a day and passes them in.
 *
 * Why lists and not reverse DNS: the check has to run on every request that claims to be one of these
 * crawlers, before the CMS loads, and a DNS lookup can hold a PHP worker for seconds. Comparing an address
 * with a few hundred ranges costs microseconds. On 17 Dec 2026 a site got ~6,000 requests in 16 minutes
 * from 6,007 addresses, one or two each, under a crawler's name: no per-address limit could see it, but
 * none of those addresses was on the crawler's list.
 *
 * A request whose list is missing or stale (not refreshed for STALE_AFTER) is never called fake: a list
 * that failed to download must not lock the real crawler out.
 */
final class BotLists
{
    public const STALE_AFTER = 10 * 86400;
    private const MAX_PREFIXES = 5000;

    /**
     * id => where the company publishes its addresses, and the User-Agent tokens (lower case) that claim
     * to be it. Every file has the same shape: {"creationTime": "...", "prefixes": [{"ipv4Prefix": "..."},
     * {"ipv6Prefix": "..."}]}. Checked by hand on 18 Dec 2026, from each company's own documentation.
     *
     * Google publishes four lists (common crawlers, special-case crawlers and two of user-triggered
     * fetchers); a Google token is believed when the address is on any of them, so no real Google fetcher
     * is refused.
     */
    // phpcs:disable PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- address lists downloaded once a day by the site, never loaded in a page.
    public const SOURCES = [
        'anthropic' => [
            'urls' => ['https://claude.com/crawling/bots.json'],
            'agents' => ['claudebot', 'claude-user', 'claude-searchbot', 'anthropic-ai'],
        ],
        'openai_gptbot' => ['urls' => ['https://openai.com/gptbot.json'], 'agents' => ['gptbot']],
        'openai_search' => ['urls' => ['https://openai.com/searchbot.json'], 'agents' => ['oai-searchbot']],
        'openai_user' => ['urls' => ['https://openai.com/chatgpt-user.json'], 'agents' => ['chatgpt-user']],
        'perplexity_bot' => ['urls' => ['https://www.perplexity.ai/perplexitybot.json'], 'agents' => ['perplexitybot']],
        'perplexity_user' => ['urls' => ['https://www.perplexity.ai/perplexity-user.json'], 'agents' => ['perplexity-user']],
        'google' => [
            'urls' => [
                'https://developers.google.com/static/crawling/ipranges/common-crawlers.json',
                'https://developers.google.com/static/crawling/ipranges/special-crawlers.json',
                'https://developers.google.com/static/crawling/ipranges/user-triggered-fetchers.json',
                'https://developers.google.com/static/crawling/ipranges/user-triggered-fetchers-google.json',
            ],
            'agents' => ['googlebot', 'googleother', 'google-inspectiontool', 'adsbot-google', 'mediapartners-google', 'google-extended'],
        ],
        'bing' => ['urls' => ['https://www.bing.com/toolbox/bingbot.json'], 'agents' => ['bingbot', 'adidxbot', 'msnbot']],
        'apple' => ['urls' => ['https://search.developer.apple.com/applebot.json'], 'agents' => ['applebot']],
    ];
    // phpcs:enable

    /** The list this User-Agent claims to belong to, or '' when it claims none of them. */
    public static function claimed(string $userAgent): string
    {
        $ua = strtolower($userAgent);
        if ($ua === '') {
            return '';
        }
        foreach (self::SOURCES as $id => $source) {
            foreach ($source['agents'] as $token) {
                if (str_contains($ua, $token)) {
                    return $id;
                }
            }
        }

        return '';
    }

    /**
     * The ranges in one downloaded file, or null when it is not such a file. Every range is checked:
     * a valid address, a prefix length that fits, and nothing wider than /8 (IPv4) or /16 (IPv6), so a
     * broken or tampered file cannot whitelist the whole internet.
     *
     * @return list<string>|null
     */
    public static function parse(string $json): ?array
    {
        $doc = json_decode($json, true);
        if (!is_array($doc) || !isset($doc['prefixes']) || !is_array($doc['prefixes'])) {
            return null;
        }
        $nets = [];
        foreach ($doc['prefixes'] as $entry) {
            if (!is_array($entry)) {
                continue;
            }
            $cidr = $entry['ipv4Prefix'] ?? ($entry['ipv6Prefix'] ?? null);
            if (is_string($cidr) && self::validRange($cidr)) {
                $nets[] = strtolower($cidr);
            }
            if (count($nets) >= self::MAX_PREFIXES) {
                break;
            }
        }

        return array_values(array_unique($nets));
    }

    private static function validRange(string $cidr): bool
    {
        $parts = explode('/', $cidr);
        if (count($parts) !== 2 || !ctype_digit($parts[1])) {
            return false;
        }
        $bits = (int) $parts[1];
        if (filter_var($parts[0], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            return $bits >= 8 && $bits <= 32;
        }
        if (filter_var($parts[0], FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
            return $bits >= 16 && $bits <= 128;
        }

        return false;
    }

    /**
     * What a request is, for the crawler lists:
     * - 'none': it does not claim to be one of these crawlers;
     * - 'verified': it claims one, and its address is on that company's list;
     * - 'fake': it claims one, the list is fresh, and the address is not on it;
     * - 'unknown': it claims one, but the list is missing, empty or stale: let it through.
     *
     * @param array<string, mixed> $lists id => ['at' => unix time of the download, 'nets' => list<string>]
     */
    public static function verdict(string $userAgent, string $ip, array $lists, int $now): string
    {
        $id = self::claimed($userAgent);
        if ($id === '') {
            return 'none';
        }
        $list = $lists[$id] ?? null;
        $nets = is_array($list) && is_array($list['nets'] ?? null) ? array_values(array_map('strval', $list['nets'])) : [];
        $at = is_array($list) ? (int) ($list['at'] ?? 0) : 0;
        if ($nets === [] || $at < $now - self::STALE_AFTER || filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return 'unknown';
        }

        return NetList::contains($nets, $ip) ? 'verified' : 'fake';
    }

    /**
     * Counts one fake crawler in a per-day file (one byte per request, so the size is the count) and says
     * whether this one is worth a line in the log: the first 20 of the day, then one in a hundred. Thousands
     * of fake requests a minute must not become thousands of database rows.
     *
     * @return array{count: int, sample: bool}
     */
    public static function countFake(string $dir, int $now): array
    {
        $file = rtrim($dir, '/') . '/' . self::counterName($now);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- may run before the CMS loads; one appended byte
        if (@file_put_contents($file, '1', FILE_APPEND | LOCK_EX) === false) {
            return ['count' => 0, 'sample' => false];
        }
        clearstatcache(true, $file);
        $count = (int) @filesize($file);

        return ['count' => $count, 'sample' => $count <= 20 || $count % 100 === 0];
    }

    public static function counterName(int $now): string
    {
        return 'fake-bots-' . gmdate('Ymd', $now) . '.cnt';
    }

    /**
     * Fake crawlers refused or noted per day, newest first, from the counter files in $dir.
     *
     * @return array<string, int> 'YYYY-MM-DD' => count
     */
    public static function daily(string $dir, int $days = 14): array
    {
        $out = [];
        foreach ((array) glob(rtrim($dir, '/') . '/fake-bots-*.cnt') as $file) {
            if (is_string($file) && preg_match('/fake-bots-(\d{4})(\d{2})(\d{2})\.cnt$/', $file, $m) === 1) {
                $out[$m[1] . '-' . $m[2] . '-' . $m[3]] = (int) @filesize($file);
            }
        }
        krsort($out);

        return array_slice($out, 0, $days, true);
    }

    /** Deletes counter files older than $keepDays. */
    public static function cleanup(string $dir, int $now, int $keepDays = 30): void
    {
        $limit = gmdate('Ymd', $now - $keepDays * 86400);
        foreach ((array) glob(rtrim($dir, '/') . '/fake-bots-*.cnt') as $file) {
            if (is_string($file) && preg_match('/fake-bots-(\d{8})\.cnt$/', $file, $m) === 1 && $m[1] < $limit) {
                @unlink($file); // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink,WordPress.PHP.NoSilencedErrors -- plain file in Draco's own folder
            }
        }
    }

    /** The short answer a fake crawler gets: no page, no CMS, nothing to learn from. */
    public static function refuse(): void
    {
        http_response_code(403);
        header('Content-Type: text/plain; charset=UTF-8');
        header('Cache-Control: no-store, private');
        header('X-Robots-Tag: noindex, nofollow');
        echo 'Forbidden';
    }
}
