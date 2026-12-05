<?php

declare(strict_types=1);

namespace DracoInsomnis\Core;

/**
 * A signed "this page was loaded at T" value that the form sends back.
 *
 * Cached pages hand out old stamps, so an old stamp only means "slow", which is fine. What matters is
 * that a script posting straight to the endpoint has none, or a forged one. Past the site's maximum age
 * (30 days unless the site says otherwise; 0 = never) a stamp is "expired": a stamp harvested once and
 * replayed for months stops passing as a fresh visit, while a page cached for a week still does.
 */
final class FormStamp
{
    public static function make(string $key, int $now): string
    {
        return $now . '.' . substr(hash_hmac('sha256', 'draco|' . $now, $key), 0, 20);
    }

    public const MAX_AGE_DAYS = 30;

    /** @return array{state: 'missing'|'invalid'|'expired'|'ok', elapsed: int|null} */
    public static function check(string $key, string $stamp, int $now, int $maxAge = 0): array
    {
        $stamp = trim($stamp);
        if ($stamp === '') {
            return ['state' => 'missing', 'elapsed' => null];
        }
        if (preg_match('/^(\d{9,11})\.([a-f0-9]{20})$/', $stamp, $m) !== 1) {
            return ['state' => 'invalid', 'elapsed' => null];
        }
        $time = (int) $m[1];
        if (!hash_equals(self::make($key, $time), $stamp) || $time > $now + 60) {
            return ['state' => 'invalid', 'elapsed' => null];
        }

        $elapsed = max(0, $now - $time);
        if ($maxAge > 0 && $elapsed > $maxAge) {
            return ['state' => 'expired', 'elapsed' => $elapsed];
        }

        return ['state' => 'ok', 'elapsed' => $elapsed];
    }

    /** Maximum age in seconds from the site's setting in days: '' means the default, '0' never expires. */
    public static function maxAge(string $days): int
    {
        $days = trim($days);
        if ($days === '' || !ctype_digit($days)) {
            return self::MAX_AGE_DAYS * 86400;
        }

        return min((int) $days, 3650) * 86400;
    }
}
