<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

/**
 * The list of other sites and the report-only content policy (docs/adr/0012), without WordPress.
 */
final class ThirdPartyList
{
    public const MAX = 200;
    /** Hosts per directive in the header, at most: the most recently seen. */
    public const MAX_IN_POLICY = 60;
    public const MAX_REPORT_BYTES = 8192;
    public const KINDS = ['script', 'frame', 'style', 'connect'];

    /**
     * Adds what was found to the list. A host a scan sees counts as seen by the scan from then on. Past
     * MAX, the hosts seen longest ago are dropped.
     *
     * @param array<string, array{kinds: list<string>, first: int, last: int, via: string, n: int}> $list
     * @param array<string, list<string>> $found host => kinds
     * @param string $via 'scan' or 'report'
     * @return array<string, array{kinds: list<string>, first: int, last: int, via: string, n: int}>
     */
    public static function merge(array $list, array $found, string $via, int $now): array
    {
        foreach ($found as $host => $kinds) {
            $host = (string) $host;
            if (PageScripts::hostOf('https://' . $host) !== $host) {
                continue;
            }
            $h = $list[$host] ?? ['kinds' => [], 'first' => $now, 'last' => $now, 'via' => $via, 'n' => 0];
            $h['kinds'] = array_values(array_intersect(self::KINDS, array_unique(array_merge($h['kinds'], array_map('strval', (array) $kinds)))));
            $h['last'] = $now;
            if ($via === 'scan') {
                $h['via'] = 'scan';
            } else {
                $h['n']++;
            }
            $list[$host] = $h;
        }
        if (count($list) > self::MAX) {
            uasort($list, static fn (array $a, array $b): int => $b['last'] <=> $a['last']);
            $list = array_slice($list, 0, self::MAX, true);
        }
        ksort($list);

        return $list;
    }

    /**
     * The policy for a list of hosts. 'unsafe-inline' and 'unsafe-eval' are allowed, so only other sites
     * are reported, not the site's own inline code. Style sheets are listed but not in the policy.
     *
     * @param array<string, array{kinds: list<string>, last: int}> $list
     */
    public static function policy(array $list, string $reportUrl): string
    {
        $by = ['script' => [], 'frame' => [], 'connect' => []];
        uasort($list, static fn (array $a, array $b): int => $b['last'] <=> $a['last']);
        foreach ($list as $host => $h) {
            foreach (array_keys($by) as $kind) {
                if (in_array($kind, $h['kinds'], true) && count($by[$kind]) < self::MAX_IN_POLICY) {
                    $by[$kind][] = (string) $host;
                }
            }
        }
        foreach ($by as $kind => $hosts) {
            sort($hosts);
            $by[$kind] = $hosts === [] ? '' : ' ' . implode(' ', $hosts);
        }

        return "script-src 'self' 'unsafe-inline' 'unsafe-eval' blob: data:" . $by['script']
            . "; frame-src 'self' blob: data:" . $by['frame']
            . "; connect-src 'self'" . $by['connect']
            // Only report-uri: with report-to, Chromium switches to the Reporting API, which batches reports and
            // in a lab sent none in 80 seconds; report-uri is posted at once, and Firefox and Safari read it too.
            . '; report-uri ' . $reportUrl;
    }

    /**
     * What a browser's report says, in either format (application/csp-report, or the Reporting API's
     * list). Only the blocked host and the kind are read.
     *
     * @param list<string> $own the site's own host names
     * @return array<string, list<string>> host => kinds
     */
    public static function parseReport(string $body, array $own): array
    {
        if ($body === '' || strlen($body) > self::MAX_REPORT_BYTES) {
            return [];
        }
        $d = json_decode($body, true);
        if (!is_array($d)) {
            return [];
        }
        $reports = [];
        if (isset($d['csp-report']) && is_array($d['csp-report'])) {
            $r = $d['csp-report'];
            $reports[] = [(string) ($r['blocked-uri'] ?? ''), (string) ($r['effective-directive'] ?? ($r['violated-directive'] ?? ''))];
        } elseif (array_is_list($d)) {
            foreach (array_slice($d, 0, 20) as $r) {
                if (is_array($r) && ($r['type'] ?? '') === 'csp-violation' && is_array($r['body'] ?? null)) {
                    $reports[] = [(string) ($r['body']['blockedURL'] ?? ''), (string) ($r['body']['effectiveDirective'] ?? '')];
                }
            }
        }
        $out = [];
        foreach ($reports as [$url, $directive]) {
            $kind = self::kindOf($directive);
            $host = PageScripts::hostOf((string) preg_replace('#^ws(s?)://#i', 'http$1://', $url));
            if ($kind === '' || $host === '' || PageScripts::isOwn($host, $own)) {
                continue;
            }
            $out[$host][$kind] = true;
        }

        return array_map(static fn (array $k): array => array_keys($k), $out);
    }

    /** The kind of a violated directive: script, frame or connect; '' for any other. */
    public static function kindOf(string $directive): string
    {
        $d = strtolower(explode(' ', trim($directive))[0]);

        return match (true) {
            str_starts_with($d, 'script-src') => 'script',
            in_array($d, ['frame-src', 'child-src'], true) => 'frame',
            $d === 'connect-src' => 'connect',
            default => '',
        };
    }
}
