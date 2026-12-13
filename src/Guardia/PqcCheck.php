<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

defined('ABSPATH') || exit;

/**
 * Post-quantum readiness (docs/adr/0015), phases 1 and 2: once a day Draco opens one TLS connection from
 * PHP to the site's own address and keeps what it showed (protocol, cipher, certificate chain), a point of
 * history, and an e-mail when a warning appears (RSA under 3072 bits, TLS 1.2 or older, a certificate
 * expiring in under 14 days or expired). Read only: no TLS or server setting is changed, nothing is sent
 * anywhere else, and it does not feed the security posture (ADR 0006).
 */
final class PqcCheck
{
    public const HOOK = 'draco_pqc_check';
    public const OPTION_HISTORY = 'draco_pqc_history';
    public const OPTION_LAST = 'draco_pqc_last';
    public const OPTION_ALERTED = 'draco_pqc_alerted';

    public const ERR_NOT_HTTPS = 'not_https';
    public const ERR_NO_OPENSSL = 'no_openssl';
    public const ERR_CONNECT = 'connect';

    /** Seconds for each connection and for the answer's headers. */
    private const TIMEOUT = 5;

    public static function register(): void
    {
        add_action(self::HOOK, [self::class, 'run']);
        add_action('init', [self::class, 'schedule']);
    }

    public static function schedule(): void
    {
        if (wp_next_scheduled(self::HOOK) === false) {
            wp_schedule_event(time() + HOUR_IN_SECONDS, 'daily', self::HOOK);
        }
    }

    /**
     * Looks once, keeps the result and today's point, and mails new warnings.
     *
     * @return array<string, mixed> the observation
     */
    public static function run(): array
    {
        $obs = self::observe();
        update_option(self::OPTION_LAST, $obs, false);
        $s = Pqc::score($obs, (int) $obs['at']);
        if ($s['observable'] > 0) {
            update_option(self::OPTION_HISTORY, Pqc::push(self::history(), gmdate('Y-m-d', (int) $obs['at']), $s['score'], $s['observable']), false);
        }
        if (!empty($obs['handshake'])) {
            // A day without a connection says nothing: the warnings already mailed stay as they were.
            self::alert($s['warnings']);
        }

        return $obs;
    }

    /** @return array<string, mixed>|null the last observation, null before the first */
    public static function last(): ?array
    {
        $last = get_option(self::OPTION_LAST, null);

        return is_array($last) && isset($last['at']) ? $last : null;
    }

    /** @return list<array{date: string, score: int, observable: int}> */
    public static function history(): array
    {
        $h = get_option(self::OPTION_HISTORY, []);

        return is_array($h) ? array_values(array_filter($h, 'is_array')) : [];
    }

    /**
     * One look at the site's entry point, as PHP sees it from the server.
     *
     * @return array{at: int, host: string, error: string, handshake: bool, verified: bool, tls: string, cipher: string, chain: list<array<string, mixed>>, where: string, openssl: string}
     */
    public static function observe(): array
    {
        $url = (string) home_url('/');
        $host = (string) wp_parse_url($url, PHP_URL_HOST);
        $obs = [
            'at' => time(), 'host' => $host, 'error' => '', 'handshake' => false, 'verified' => false,
            'tls' => '', 'cipher' => '', 'chain' => [], 'where' => '',
            'openssl' => defined('OPENSSL_VERSION_TEXT') ? (string) OPENSSL_VERSION_TEXT : '',
        ];
        /**
         * Filters the observation before Draco connects: return an array with the same keys to use it
         * instead (tests, or a host that measures the entry point itself). null connects as usual.
         */
        $pre = apply_filters('draco_insomnis_pqc_pre_observe', null, $host);
        if (is_array($pre)) {
            return self::clean(array_merge($obs, $pre));
        }
        if (strtolower((string) wp_parse_url($url, PHP_URL_SCHEME)) !== 'https' || $host === '') {
            $obs['error'] = self::ERR_NOT_HTTPS;

            return $obs;
        }
        if (!function_exists('openssl_x509_parse') || !function_exists('stream_socket_client')) {
            $obs['error'] = self::ERR_NO_OPENSSL;

            return $obs;
        }
        $port = (int) wp_parse_url($url, PHP_URL_PORT);
        $port = $port > 0 ? $port : 443;
        // Checked first, with WordPress's own list of authorities; only if that fails, once more without the
        // check, to read what the site presents (an expired certificate fails the check, and is worth a warning).
        foreach ([true, false] as $verify) {
            $seen = self::connect($host, $port, $verify);
            if ($seen !== null) {
                return self::clean(array_merge($obs, $seen, ['handshake' => true, 'verified' => $verify]));
            }
        }
        $obs['error'] = self::ERR_CONNECT;

        return $obs;
    }

    /**
     * @return array{tls: string, cipher: string, chain: list<array<string, mixed>>, where: string}|null
     */
    private static function connect(string $host, int $port, bool $verify): ?array
    {
        $ssl = [
            'capture_peer_cert' => true,
            'capture_peer_cert_chain' => true,
            'verify_peer' => $verify,
            'verify_peer_name' => $verify,
            'allow_self_signed' => false,
            'peer_name' => $host,
            'SNI_enabled' => true,
        ];
        $bundle = ABSPATH . WPINC . '/certificates/ca-bundle.crt';
        if ($verify && is_readable($bundle)) {
            $ssl['cafile'] = $bundle;
        }
        $ctx = stream_context_create(['ssl' => $ssl]);
        $fh = @stream_socket_client('ssl://' . $host . ':' . $port, $errno, $error, self::TIMEOUT, STREAM_CLIENT_CONNECT, $ctx); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- a failed connection is an answer here, not a warning
        if ($fh === false) {
            return null;
        }
        $meta = stream_get_meta_data($fh);
        $crypto = isset($meta['crypto']) && is_array($meta['crypto']) ? $meta['crypto'] : [];
        $params = stream_context_get_params($fh);
        $certs = (array) ($params['options']['ssl']['peer_certificate_chain'] ?? []);
        if ($certs === [] && isset($params['options']['ssl']['peer_certificate'])) {
            $certs = [$params['options']['ssl']['peer_certificate']];
        }
        $chain = [];
        foreach (array_slice($certs, 0, 6) as $cert) {
            $parsed = openssl_x509_parse($cert);
            if (!is_array($parsed)) {
                continue;
            }
            $pub = openssl_pkey_get_public($cert);
            $details = $pub !== false ? openssl_pkey_get_details($pub) : false;
            $chain[] = Pqc::cert($parsed, is_array($details) ? $details : []);
        }
        // Who answered: the headers of one HEAD request on the same connection.
        stream_set_timeout($fh, self::TIMEOUT);
        $raw = '';
        if (@fwrite($fh, "HEAD / HTTP/1.1\r\nHost: " . $host . "\r\nUser-Agent: Draco-Insomnis readiness check\r\nConnection: close\r\n\r\n") !== false) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- a socket, not a file
            while (!feof($fh) && strlen($raw) < 8192 && !str_contains($raw, "\r\n\r\n")) {
                $part = fread($fh, 1024); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- a socket, not a file
                if ($part === false || $part === '') {
                    break;
                }
                $raw .= $part;
            }
        }
        fclose($fh); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- a socket, not a file

        return [
            'tls' => Pqc::tlsVersion((string) ($crypto['protocol'] ?? '')),
            'cipher' => substr((string) ($crypto['cipher_name'] ?? ''), 0, 80),
            'chain' => $chain,
            'where' => Pqc::where((string) ($chain[0]['issuer'] ?? ''), Pqc::headers($raw)),
        ];
    }

    /**
     * @param array<string, mixed> $obs
     * @return array{at: int, host: string, error: string, handshake: bool, verified: bool, tls: string, cipher: string, chain: list<array<string, mixed>>, where: string, openssl: string}
     */
    private static function clean(array $obs): array
    {
        return [
            'at' => (int) $obs['at'],
            'host' => (string) $obs['host'],
            'error' => (string) $obs['error'],
            'handshake' => (bool) $obs['handshake'],
            'verified' => (bool) $obs['verified'],
            'tls' => (string) $obs['tls'],
            'cipher' => (string) $obs['cipher'],
            'chain' => array_values(array_filter((array) $obs['chain'], 'is_array')),
            'where' => (string) $obs['where'],
            'openssl' => (string) $obs['openssl'],
        ];
    }

    /**
     * The text of one warning, for the card and the e-mail.
     *
     * @param array{code: string, value: string} $w
     */
    public static function warningText(array $w): string
    {
        switch ($w['code']) {
            case Pqc::W_RSA:
                /* translators: %s: key length in bits, such as 2048 */
                return sprintf(__('RSA %s key in the certificate: ECDSA, or RSA 3072 or longer, is the stronger choice.', 'draco-insomnis'), $w['value']);
            case Pqc::W_TLS:
                /* translators: %s: TLS version, such as 1.2 */
                return sprintf(__('TLS %s at the entry point: TLS 1.3 is the version that post-quantum key agreement needs.', 'draco-insomnis'), $w['value']);
            case Pqc::W_SOON:
                /* translators: %s: date */
                return sprintf(__('The certificate expires on %s, in under 14 days.', 'draco-insomnis'), gmdate('Y-m-d', (int) $w['value']));
            case Pqc::W_EXPIRED:
                /* translators: %s: date */
                return sprintf(__('The certificate expired on %s.', 'draco-insomnis'), gmdate('Y-m-d', (int) $w['value']));
        }

        return $w['code'];
    }

    /** Expired and old TLS are medium; a short RSA key and a near expiry are notes. */
    public static function warningLevel(string $code): string
    {
        return in_array($code, [Pqc::W_EXPIRED, Pqc::W_TLS], true) ? Diff::MEDIUM : Diff::INFO;
    }

    /**
     * One e-mail when a warning appears, under Vigía's e-mail switch, to the same addresses. A warning
     * that stays is not mailed again; when it goes away and comes back, it is.
     *
     * @param list<array{code: string, value: string}> $warnings
     */
    private static function alert(array $warnings): void
    {
        $keys = array_map([Pqc::class, 'warningKey'], $warnings);
        $before = get_option(self::OPTION_ALERTED, []);
        $fresh = Pqc::fresh($keys, is_array($before) ? array_map('strval', $before) : []);
        update_option(self::OPTION_ALERTED, $keys, false);
        if ($fresh === [] || !Alerts::enabled()) {
            return;
        }
        $new = array_values(array_filter($warnings, static fn (array $w): bool => in_array(Pqc::warningKey($w), $fresh, true)));
        usort($new, static fn (array $a, array $b): int => (self::warningLevel($a['code']) === Diff::MEDIUM ? 0 : 1) <=> (self::warningLevel($b['code']) === Diff::MEDIUM ? 0 : 1));
        $site = wp_specialchars_decode((string) get_bloginfo('name'), ENT_QUOTES);
        $title = __('Quantum readiness: something to look at', 'draco-insomnis');
        /* translators: %s: site name */
        $intro = sprintf(__('Vigía\'s daily look at the certificate and TLS of %s found:', 'draco-insomnis'), $site);
        $lines = array_map(static fn (array $w): string => Admin::severityLabel(self::warningLevel($w['code'])) . ' · ' . self::warningText($w), $new);
        $tail = __('Draco only observes: it changed nothing. The certificate and the TLS version are set by your hosting or CDN; ask them if you cannot change them yourself. This e-mail is sent once for each change.', 'draco-insomnis');
        $url = admin_url('admin.php?page=' . Admin::SLUG . '#draco-pqc');
        $plain = $intro . "\n\n" . implode("\n", $lines) . "\n\n" . $tail . "\n\n" . $url;
        foreach (Alerts::recipients() as $email) {
            \DracoInsomnis\Mail\Template::send($email, sprintf('[%s] %s', $site, $title), $plain, $title, array_merge([$intro], $lines), [
                'tone' => 'orange', 'url' => $url, 'button' => __('Open Vigía', 'draco-insomnis'), 'after' => [$tail],
            ]);
        }
    }
}
