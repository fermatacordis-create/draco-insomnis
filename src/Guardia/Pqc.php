<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

/**
 * Post-quantum readiness (docs/adr/0015), the pure part: what one TLS connection to the site's own
 * address showed, reduced to facts, scored, turned into warnings, and the daily history.
 *
 * No WordPress and no network here, so the unit tests load it. PqcCheck makes the connection and keeps
 * the results; PqcCard shows them.
 *
 * Rules (ADR 0015, 2.2 and 2.4): a row is left out of the total only when its source was not observed at
 * all (no handshake: TLS, key and validity; ML-KEM always from PHP; ML-DSA until phase 4). Inside an
 * observed source a missing fact scores 0, never a pass.
 */
final class Pqc
{
    public const TLS_POINTS = 25;
    public const KEY_POINTS = 25;
    public const VALIDITY_POINTS = 20;
    public const VALIDITY_SOON_POINTS = 10;
    public const MLKEM_POINTS = 15;
    public const MLDSA_POINTS = 15;
    /** Under this many days a certificate takes half the validity points and warns (phase 2). */
    public const SOON_DAYS = 14;
    /** RSA keys this long or longer are strong. */
    public const STRONG_RSA_BITS = 3072;
    /** Points of history kept: two years, one a day. */
    public const HISTORY_MAX = 730;

    public const PASS = 'pass';
    public const PARTIAL = 'partial';
    public const FAIL = 'fail';
    public const UNKNOWN = 'unknown';

    public const W_RSA = 'rsa';
    public const W_TLS = 'tls';
    public const W_SOON = 'soon';
    public const W_EXPIRED = 'expired';

    /** 'TLSv1.3' → '1.3', 'TLSv1' → '1.0', 'SSLv3' → 'ssl3'; '' when it does not say. */
    public static function tlsVersion(string $protocol): string
    {
        $p = strtoupper(trim($protocol));
        if (preg_match('/^TLSV?1(?:\.([0-3]))?$/', $p, $m) === 1) {
            return '1.' . ($m[1] ?? '0');
        }
        if (preg_match('/^SSLV?([23])$/', $p, $m) === 1) {
            return 'ssl' . $m[1];
        }

        return '';
    }

    /** openssl_pkey_get_details()['type'] as a name: rsa, dsa, dh, ec; '' for anything else. */
    public static function keyType(int $type): string
    {
        $names = [0 => 'rsa', 1 => 'dsa', 2 => 'dh', 3 => 'ec']; // OPENSSL_KEYTYPE_RSA, _DSA, _DH, _EC
        foreach (['OPENSSL_KEYTYPE_RSA' => 'rsa', 'OPENSSL_KEYTYPE_DSA' => 'dsa', 'OPENSSL_KEYTYPE_DH' => 'dh', 'OPENSSL_KEYTYPE_EC' => 'ec', 'OPENSSL_KEYTYPE_ED25519' => 'ed25519', 'OPENSSL_KEYTYPE_ED448' => 'ed448'] as $const => $name) {
            if (defined($const)) {
                $names[(int) constant($const)] = $name;
            }
        }

        return $names[$type] ?? '';
    }

    /**
     * One certificate, as openssl_x509_parse() and openssl_pkey_get_details() give it, reduced to what the
     * card shows. Missing parts stay empty or 0: they are never filled in.
     *
     * @param array<string, mixed> $parsed openssl_x509_parse()
     * @param array<string, mixed> $key    openssl_pkey_get_details(), or [] when it could not be read
     * @return array{subject: string, issuer: string, sig: string, key: string, bits: int, curve: string, from: int, to: int}
     */
    public static function cert(array $parsed, array $key): array
    {
        $name = static function ($dn): string {
            if (!is_array($dn)) {
                return '';
            }
            $cn = $dn['CN'] ?? '';
            $o = $dn['O'] ?? '';
            $cn = is_array($cn) ? (string) reset($cn) : (string) $cn;
            $o = is_array($o) ? (string) reset($o) : (string) $o;

            return $o !== '' && $cn !== '' && $o !== $cn ? $o . ' ' . $cn : ($cn !== '' ? $cn : $o);
        };

        return [
            'subject' => substr($name($parsed['subject'] ?? null), 0, 200),
            'issuer' => substr($name($parsed['issuer'] ?? null), 0, 200),
            'sig' => substr((string) ($parsed['signatureTypeSN'] ?? ''), 0, 80),
            'key' => isset($key['type']) ? self::keyType((int) $key['type']) : '',
            'bits' => (int) ($key['bits'] ?? 0),
            'curve' => substr((string) ($key['ec']['curve_name'] ?? ''), 0, 40),
            'from' => (int) ($parsed['validFrom_time_t'] ?? 0),
            'to' => (int) ($parsed['validTo_time_t'] ?? 0),
        ];
    }

    /**
     * Header lines of an HTTP answer, names in lower case. Only the head; the first value wins.
     *
     * @return array<string, string>
     */
    public static function headers(string $raw): array
    {
        $head = explode("\r\n\r\n", $raw, 2)[0];
        $out = [];
        foreach (preg_split('/\r?\n/', $head) ?: [] as $line) {
            $pos = strpos($line, ':');
            if ($pos === false || $pos === 0) {
                continue;
            }
            $name = strtolower(trim(substr($line, 0, $pos)));
            if (!isset($out[$name])) {
                $out[$name] = substr(trim(substr($line, $pos + 1)), 0, 200);
            }
        }

        return $out;
    }

    /**
     * Where the connection ended, when the answer says so: a CDN or proxy name, or '' for «entry point».
     *
     * @param array<string, string> $headers headers()
     */
    public static function where(string $issuer, array $headers): string
    {
        $server = strtolower($headers['server'] ?? '');
        if (isset($headers['cf-ray']) || str_contains($server, 'cloudflare') || stripos($issuer, 'cloudflare') !== false) {
            return 'Cloudflare';
        }
        if (isset($headers['x-amz-cf-id']) || str_contains($server, 'cloudfront')) {
            return 'Amazon CloudFront';
        }
        if (str_contains($server, 'akamai')) {
            return 'Akamai';
        }
        if (isset($headers['x-sucuri-id'])) {
            return 'Sucuri';
        }
        if (str_contains($server, 'bunnycdn')) {
            return 'Bunny CDN';
        }
        if (str_contains($server, 'hcdn')) {
            return 'Hostinger CDN';
        }
        if (isset($headers['x-fastly-request-id']) || str_contains($server, 'fastly')) {
            return 'Fastly';
        }

        return '';
    }

    /**
     * The score of one observation (ADR 0015, 2.4). Rows: tls, key, validity, mlkem, mldsa; each with
     * its state, points and the most it can give. Unknown rows are left out of «observable».
     *
     * @param array<string, mixed> $obs handshake (bool), verified (bool), tls (string, tlsVersion()), chain (list of cert())
     * @return array{score: int, observable: int, rows: array<string, array{state: string, points: int, max: int}>, days: int|null, warnings: list<array{code: string, value: string}>}
     */
    public static function score(array $obs, int $now): array
    {
        $handshake = !empty($obs['handshake']);
        $tls = (string) ($obs['tls'] ?? '');
        $leaf = $handshake && isset($obs['chain'][0]) && is_array($obs['chain'][0]) ? $obs['chain'][0] : null;
        $rows = [];
        $warnings = [];
        $days = null;

        if (!$handshake) {
            $rows['tls'] = ['state' => self::UNKNOWN, 'points' => 0, 'max' => self::TLS_POINTS];
        } else {
            $ok = $tls === '1.3';
            $rows['tls'] = ['state' => $ok ? self::PASS : self::FAIL, 'points' => $ok ? self::TLS_POINTS : 0, 'max' => self::TLS_POINTS];
            if ($tls !== '' && !$ok) {
                $warnings[] = ['code' => self::W_TLS, 'value' => $tls];
            }
        }

        if ($leaf === null) {
            $rows['key'] = ['state' => self::UNKNOWN, 'points' => 0, 'max' => self::KEY_POINTS];
            $rows['validity'] = ['state' => self::UNKNOWN, 'points' => 0, 'max' => self::VALIDITY_POINTS];
        } else {
            $type = (string) ($leaf['key'] ?? '');
            $bits = (int) ($leaf['bits'] ?? 0);
            $strong = $type === 'ec' || ($type === 'rsa' && $bits >= self::STRONG_RSA_BITS);
            $rows['key'] = ['state' => $strong ? self::PASS : self::FAIL, 'points' => $strong ? self::KEY_POINTS : 0, 'max' => self::KEY_POINTS];
            if ($type === 'rsa' && $bits > 0 && $bits < self::STRONG_RSA_BITS) {
                $warnings[] = ['code' => self::W_RSA, 'value' => (string) $bits];
            }

            $from = (int) ($leaf['from'] ?? 0);
            $to = (int) ($leaf['to'] ?? 0);
            $points = 0;
            $state = self::FAIL;
            if ($to > 0) {
                $days = (int) floor(($to - $now) / 86400);
                if ($to <= $now) {
                    $warnings[] = ['code' => self::W_EXPIRED, 'value' => (string) $to];
                } else {
                    if ($days < self::SOON_DAYS) {
                        $warnings[] = ['code' => self::W_SOON, 'value' => (string) $to];
                    }
                    // Valid only when it was checked, has started and has not ended.
                    if (!empty($obs['verified']) && $from > 0 && $from <= $now) {
                        $soon = $days < self::SOON_DAYS;
                        $points = $soon ? self::VALIDITY_SOON_POINTS : self::VALIDITY_POINTS;
                        $state = $soon ? self::PARTIAL : self::PASS;
                    }
                }
            }
            $rows['validity'] = ['state' => $state, 'points' => $points, 'max' => self::VALIDITY_POINTS];
        }

        // Phase 3: PHP does not report the key-agreement group (ADR 0015, 2.2). Phase 4 is not built yet.
        $rows['mlkem'] = ['state' => self::UNKNOWN, 'points' => 0, 'max' => self::MLKEM_POINTS];
        $rows['mldsa'] = ['state' => self::UNKNOWN, 'points' => 0, 'max' => self::MLDSA_POINTS];

        $score = 0;
        $observable = 0;
        foreach ($rows as $r) {
            if ($r['state'] !== self::UNKNOWN) {
                $score += $r['points'];
                $observable += $r['max'];
            }
        }

        return ['score' => $score, 'observable' => $observable, 'rows' => $rows, 'days' => $days, 'warnings' => $warnings];
    }

    /** One warning as the key that says whether it was already mailed: rsa:2048, tls:1.2, soon, expired. */
    public static function warningKey(array $w): string
    {
        return in_array($w['code'], [self::W_RSA, self::W_TLS], true) ? $w['code'] . ':' . $w['value'] : (string) $w['code'];
    }

    /**
     * The warnings to mail: those in $current that were not there at the last look. A condition is mailed
     * once; when it goes away and comes back, it is mailed again.
     *
     * @param list<string> $current  warningKey() of today's warnings
     * @param list<string> $previous the keys stored at the last look
     * @return list<string>
     */
    public static function fresh(array $current, array $previous): array
    {
        return array_values(array_diff(array_unique($current), $previous));
    }

    /**
     * Adds today's point to the history: one a day (a second check the same day replaces it), oldest
     * dropped past HISTORY_MAX.
     *
     * @param list<array{date: string, score: int, observable: int}> $history
     * @return list<array{date: string, score: int, observable: int}>
     */
    public static function push(array $history, string $date, int $score, int $observable): array
    {
        $history = array_values(array_filter($history, static fn ($h): bool => is_array($h) && isset($h['date'], $h['score'], $h['observable'])));
        $point = ['date' => $date, 'score' => $score, 'observable' => $observable];
        $last = count($history) - 1;
        if ($last >= 0 && $history[$last]['date'] === $date) {
            $history[$last] = $point;
        } else {
            $history[] = $point;
        }

        return array_slice($history, -self::HISTORY_MAX);
    }
}
