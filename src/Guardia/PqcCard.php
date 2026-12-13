<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

use DracoInsomnis\Admin\Brand;

defined('ABSPATH') || exit;

/**
 * The «Quantum readiness» card of Vigía (docs/adr/0015, 2.6): read only, like the cards of ADR 0012.
 * Score over what could be observed, where it was measured, one row per check, the environment (never
 * scored), the warnings and the history. No switch: Draco changes no TLS setting.
 */
final class PqcCard
{
    /** Points of history shown on the card (all are kept). */
    private const HISTORY_SHOWN = 10;

    /** @param callable(string): string $form opens a form of Vigía for one action */
    public static function render(callable $form): void
    {
        $obs = PqcCheck::last();
        $s = $obs !== null ? Pqc::score($obs, (int) $obs['at']) : null;
        echo '<div id="draco-pqc"></div>';
        if ($s === null) {
            $pill = Brand::pill(__('Not checked yet', 'draco-insomnis'), 'off');
        } else {
            /* translators: 1: points, 2: points that could be observed */
            $pill = Brand::pill(sprintf(__('%1$d / %2$d observable', 'draco-insomnis'), $s['score'], $s['observable']), $s['observable'] === 0 ? 'off' : ($s['warnings'] === [] ? 'on' : 'warn'));
        }
        Brand::card('lock', __('Quantum readiness', 'draco-insomnis'), __('What cryptography the site\'s entry point shows today, seen from the server, and how ready it looks for the move to post-quantum cryptography. Read only: Draco changes no TLS setting. This score is not part of the security posture.', 'draco-insomnis'), $pill);
        if ($obs === null || $s === null) {
            echo '<p>' . esc_html__('Checked once a day. The first check has not run yet.', 'draco-insomnis') . '</p>';
            self::button($form);
            Brand::cardEnd();

            return;
        }
        echo '<p class="draco-posture__score"><strong style="font-size:2.4em;line-height:1">' . esc_html((string) $s['score']) . '</strong><span style="font-size:1.2em"> / ' . esc_html((string) $s['observable']) . '</span></p>';
        $where = (string) $obs['where'];
        /* translators: %s: name of a CDN or proxy, such as Cloudflare */
        echo '<p>' . esc_html($where !== '' ? sprintf(__('Measured at: entry point (%s)', 'draco-insomnis'), $where) : __('Measured at: entry point', 'draco-insomnis')) . ($obs['host'] !== '' ? ' · <code>' . esc_html((string) $obs['host']) . '</code>' : '') . '</p>';
        $errors = [
            PqcCheck::ERR_NOT_HTTPS => __('The site\'s address is not HTTPS, so there is no TLS to observe.', 'draco-insomnis'),
            PqcCheck::ERR_NO_OPENSSL => __('PHP has no OpenSSL on this server, so nothing can be observed.', 'draco-insomnis'),
            PqcCheck::ERR_CONNECT => __('No TLS connection to the site\'s own address could be made from the server, so these rows are unknown.', 'draco-insomnis'),
        ];
        if (isset($errors[(string) $obs['error']])) {
            echo '<p class="draco-callout is-warn"><span class="dashicons dashicons-info" aria-hidden="true"></span><span>' . esc_html($errors[(string) $obs['error']]) . '</span></p>';
        } elseif (!$obs['verified']) {
            echo '<p class="draco-callout is-warn"><span class="dashicons dashicons-warning" aria-hidden="true"></span><span>' . esc_html__('The certificate could not be verified from the server (expired, a name that does not match, or an unknown authority). The rows come from a connection made without that check, and validity scores 0.', 'draco-insomnis') . '</span></p>';
        }

        $leaf = $obs['chain'][0] ?? null;
        $unknown = __('Unknown', 'draco-insomnis');
        $notObserved = __('Not observed', 'draco-insomnis');
        $tls = $s['rows']['tls']['state'] === Pqc::UNKNOWN ? $unknown : ((string) $obs['tls'] === '' ? $notObserved : 'TLS ' . self::tlsLabel((string) $obs['tls']) . ((string) $obs['cipher'] !== '' ? ' · ' . (string) $obs['cipher'] : ''));
        $key = $s['rows']['key']['state'] === Pqc::UNKNOWN ? $unknown : (is_array($leaf) ? self::keyLabel($leaf) : $notObserved);
        if ($s['rows']['validity']['state'] === Pqc::UNKNOWN) {
            $validity = $unknown;
        } elseif (is_array($leaf) && (int) $leaf['to'] > 0) {
            $validity = (int) $leaf['to'] <= (int) $obs['at']
                /* translators: %s: date */
                ? sprintf(__('Expired on %s', 'draco-insomnis'), gmdate('Y-m-d', (int) $leaf['to']))
                /* translators: %s: date */
                : sprintf(__('Valid until %s', 'draco-insomnis'), gmdate('Y-m-d', (int) $leaf['to']));
        } else {
            $validity = $notObserved;
        }
        $rows = [
            'tls' => ['TLS', $tls],
            'key' => [__('Key', 'draco-insomnis'), $key],
            'validity' => [__('Validity', 'draco-insomnis'), $validity],
            'mlkem' => ['ML-KEM', __('Unknown (not visible from PHP)', 'draco-insomnis')],
            'mldsa' => ['ML-DSA', __('Unknown (not checked yet)', 'draco-insomnis')],
        ];
        echo '<div class="draco-table-wrap"><table class="widefat striped draco-table"><thead><tr><th>' . esc_html__('Check', 'draco-insomnis') . '</th><th>' . esc_html__('Observed', 'draco-insomnis') . '</th><th>' . esc_html__('Points', 'draco-insomnis') . '</th></tr></thead><tbody>';
        foreach ($rows as $id => [$label, $value]) {
            $r = $s['rows'][$id];
            $points = $r['state'] === Pqc::UNKNOWN ? __('not counted', 'draco-insomnis') : $r['points'] . ' / ' . $r['max'];
            echo '<tr><td><strong>' . esc_html($label) . '</strong></td><td>' . esc_html($value) . '</td><td>' . esc_html($points) . '</td></tr>';
        }
        echo '</tbody></table></div>';
        echo '<p class="description">' . esc_html__('Post-quantum key agreement (such as X25519MLKEM768) is negotiated by the web server, and PHP cannot see it: it is shown as unknown and left out of the score. That is not a fault of the site. Rows that cannot be observed are never counted as passed.', 'draco-insomnis') . '</p>';
        if ((string) $obs['openssl'] !== '') {
            /* translators: %s: OpenSSL version, such as «OpenSSL 3.5.5 27 Jan 2026» */
            echo '<p class="description">' . esc_html(sprintf(__('Environment: %s linked into PHP (client side, not scored).', 'draco-insomnis'), (string) $obs['openssl'])) . '</p>';
        }

        if ($s['warnings'] !== []) {
            echo '<h3 style="margin:14px 0 6px">' . esc_html__('Warnings', 'draco-insomnis') . '</h3><ul class="draco-todo">';
            foreach ($s['warnings'] as $w) {
                echo '<li><span class="dashicons dashicons-warning is-warn" aria-hidden="true"></span><span>' . esc_html(PqcCheck::warningText($w)) . '</span></li>';
            }
            echo '</ul>';
        }

        if (count($obs['chain']) > 0) {
            echo '<details class="draco-advanced" style="margin-top:10px"><summary>' . esc_html__('Certificate chain', 'draco-insomnis') . '</summary><ol style="margin:6px 0 0 18px">';
            foreach ($obs['chain'] as $c) {
                /* translators: %s: name of the authority that issued the certificate */
                $issuer = (string) $c['issuer'] !== '' ? ' · ' . sprintf(__('issued by %s', 'draco-insomnis'), (string) $c['issuer']) : '';
                echo '<li><code>' . esc_html((string) $c['subject']) . '</code>' . esc_html($issuer . ' · ' . self::keyLabel($c) . ' · ' . gmdate('Y-m-d', (int) $c['to'])) . '</li>';
            }
            echo '</ol></details>';
        }

        $history = array_slice(PqcCheck::history(), -self::HISTORY_SHOWN);
        if (count($history) > 1) {
            echo '<h3 style="margin:14px 0 6px">' . esc_html__('History', 'draco-insomnis') . '</h3><p class="description">';
            echo esc_html(implode(' · ', array_map(static fn (array $h): string => $h['date'] . '  ' . $h['score'] . ' / ' . $h['observable'], $history)));
            echo '</p>';
        }
        /* translators: %s: date and time (UTC) */
        echo '<p class="description" style="margin-top:10px">' . esc_html(sprintf(__('Last check: %s UTC', 'draco-insomnis'), gmdate('Y-m-d H:i', (int) $obs['at']))) . ' ';
        self::button($form);
        echo '</p>';
        Brand::cardEnd();
    }

    /** @param callable(string): string $form */
    private static function button(callable $form): void
    {
        echo $form('pqc_now'); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- form() escapes
        submit_button(__('Check now', 'draco-insomnis'), 'link', 'submit', false);
        echo '</form>';
    }

    private static function tlsLabel(string $tls): string
    {
        return $tls === 'ssl3' ? 'SSL 3' : ($tls === 'ssl2' ? 'SSL 2' : $tls);
    }

    /** @param array<string, mixed> $c Pqc::cert() — «ECDSA P-256 · ecdsa-with-SHA384», «RSA 2048 · sha256WithRSAEncryption» */
    private static function keyLabel(array $c): string
    {
        $curves = ['prime256v1' => 'P-256', 'secp384r1' => 'P-384', 'secp521r1' => 'P-521'];
        $type = (string) ($c['key'] ?? '');
        if ($type === 'ec') {
            $label = 'ECDSA ' . ($curves[(string) $c['curve']] ?? ((string) $c['curve'] !== '' ? (string) $c['curve'] : (string) $c['bits']));
        } elseif ($type !== '') {
            $label = strtoupper($type) . ((int) $c['bits'] > 0 ? ' ' . (int) $c['bits'] : '');
        } else {
            $label = __('Not observed', 'draco-insomnis');
        }

        return $label . ((string) ($c['sig'] ?? '') !== '' ? ' · ' . (string) $c['sig'] : '');
    }
}
