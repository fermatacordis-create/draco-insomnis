<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

defined('ABSPATH') || exit;

/**
 * The other sites the pages load from, and the report-only content policy (docs/adr/0012).
 *
 * Every scan records the hosts its page reads found (scripts, frames, style sheets). With the switch on,
 * the public pages send Content-Security-Policy-Report-Only listing them: nothing is blocked, and a
 * visitor's browser reports a host that is not on the list to the site itself. Anybody can post such a
 * report, so a reported host is only listed, never a finding. Only host names are kept (ThirdPartyList).
 */
final class ThirdParties
{
    public const OPTION = 'draco_guardia_third_parties';
    public const OPTION_CSP = 'draco_guardia_csp_report';
    public const QUERY = 'draco-csp-report';

    public static function register(): void
    {
        add_action('send_headers', [self::class, 'sendHeader']);
        add_action('init', [self::class, 'receive'], 1);
    }

    public static function cspOn(): bool
    {
        return get_option(self::OPTION_CSP, 'no') === 'yes';
    }

    /** @return array<string, array{kinds: list<string>, first: int, last: int, via: string, n: int}> host => what, when, seen by */
    public static function all(): array
    {
        $out = [];
        foreach ((array) get_option(self::OPTION, []) as $host => $h) {
            if (is_string($host) && PageScripts::hostOf('https://' . $host) === $host && is_array($h)) {
                $out[$host] = [
                    'kinds' => array_values(array_intersect(ThirdPartyList::KINDS, array_map('strval', (array) ($h['kinds'] ?? [])))),
                    'first' => (int) ($h['first'] ?? 0),
                    'last' => (int) ($h['last'] ?? 0),
                    'via' => ($h['via'] ?? '') === 'report' ? 'report' : 'scan',
                    'n' => (int) ($h['n'] ?? 0),
                ];
            }
        }

        return $out;
    }

    /** @param array<string, list<string>> $found host => kinds, from a scan's page reads */
    public static function seen(array $found): void
    {
        update_option(self::OPTION, ThirdPartyList::merge(self::all(), $found, 'scan', time()), false);
    }

    public static function reportUrl(): string
    {
        return add_query_arg(self::QUERY, '1', home_url('/'));
    }

    /** The header on public pages, when on and when nobody else sent a content policy. */
    public static function sendHeader(): void
    {
        if (!self::cspOn() || is_admin() || headers_sent() || wp_doing_ajax() || (defined('REST_REQUEST') && REST_REQUEST)) {
            return;
        }
        foreach (headers_list() as $h) {
            if (str_starts_with(strtolower(trim($h)), 'content-security-policy')) {
                return;
            }
        }
        header('Content-Security-Policy-Report-Only: ' . ThirdPartyList::policy(self::all(), self::reportUrl()));
    }

    /** A browser's report: the host is listed, within the limits; the answer is always empty. */
    public static function receive(): void
    {
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- browsers post these reports without a nonce; only a host name is kept
        if (!isset($_GET[self::QUERY]) || \DracoInsomnis\Input::method() !== 'POST') {
            return;
        }
        if (self::cspOn()) {
            self::take((string) file_get_contents('php://input', false, null, 0, ThirdPartyList::MAX_REPORT_BYTES + 1), \DracoInsomnis\WpHost::request()->via(\DracoInsomnis\WpHost::get()));
        }
        status_header(204);
        nocache_headers();
        exit;
    }

    /**
     * One report from one address: at most 60 a minute per address and 600 an hour for the site.
     *
     * @return int how many hosts it added or saw again
     */
    public static function take(string $body, string $ip): int
    {
        if (\DracoInsomnis\Shield\Store::bump('draco_csp_ip_' . md5($ip), MINUTE_IN_SECONDS) > 60 || \DracoInsomnis\Shield\Store::bump('draco_csp_all', HOUR_IN_SECONDS) > 600) {
            return 0;
        }
        $found = ThirdPartyList::parseReport($body, PageCheck::own());
        if ($found !== []) {
            update_option(self::OPTION, ThirdPartyList::merge(self::all(), $found, 'report', time()), false);
        }

        return count($found);
    }
}
