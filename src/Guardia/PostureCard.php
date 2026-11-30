<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

use DracoInsomnis\Admin\Brand;

defined('ABSPATH') || exit;

/**
 * The security posture card (docs/adr/0006), in Overview and in Integrity: the score, its grade and
 * risk, and always the causes with their points and where each one is fixed.
 */
final class PostureCard
{
    public static function render(): void
    {
        $s = PostureFacts::score();
        $tones = ['low' => 'on', 'medium' => 'log', 'high' => 'bad', 'critical' => 'bad', 'unknown' => 'off'];
        $risks = ['low' => __('Low risk', 'draco-insomnis'), 'medium' => __('Medium risk', 'draco-insomnis'), 'high' => __('High risk', 'draco-insomnis'), 'critical' => __('Critical risk', 'draco-insomnis'), 'unknown' => __('Incomplete', 'draco-insomnis')];
        echo '<div id="draco-posture"></div>';
        Brand::card('chart-bar', __('Security posture', 'draco-insomnis'), __('How exposed this site is today, from what Draco knows about it. It starts at 100 and every problem takes points away; fix the largest first.', 'draco-insomnis'), Brand::pill($risks[$s['risk']], $tones[$s['risk']]));
        echo '<p class="draco-posture__score"><strong style="font-size:2.4em;line-height:1">' . esc_html((string) $s['score']) . '</strong><span style="font-size:1.2em"> / 100</span>' . ($s['grade'] !== '' ? ' · <strong style="font-size:1.6em">' . esc_html($s['grade']) . '</strong>' : '') . '</p>';
        if ($s['grade'] === '') {
            echo '<p class="draco-callout is-warn"><span class="dashicons dashicons-info" aria-hidden="true"></span><span>' . esc_html__('No grade yet: Guardia has not taken its baseline, so most of the site was not looked at. Take it in Integrity.', 'draco-insomnis') . ' <a href="' . esc_url(admin_url('admin.php?page=' . Admin::SLUG)) . '">' . esc_html__('Open Integrity', 'draco-insomnis') . ' →</a></span></p>';
        }
        if ($s['capped']) {
            echo '<p class="draco-callout is-warn"><span class="dashicons dashicons-warning" aria-hidden="true"></span><span>' . esc_html(sprintf(
                /* translators: %d: score before the limit */
                __('Limited to D while a critical problem is open (without it the score would be %d).', 'draco-insomnis'),
                $s['raw']
            )) . '</span></p>';
        }
        if ($s['causes'] !== []) {
            echo '<ul class="draco-todo">';
            foreach ($s['causes'] as $c) {
                [$text, $url] = self::cause($c['key'], $c['count']);
                echo '<li><span class="dashicons dashicons-warning is-warn" aria-hidden="true"></span><span><strong>−' . esc_html((string) $c['points']) . '</strong> · ' . esc_html($text)
                    . ($url !== '' ? ' · <a href="' . esc_url($url) . '">' . esc_html__('Fix it', 'draco-insomnis') . ' →</a>' : '') . '</span></li>';
            }
            echo '</ul>';
        } else {
            echo '<p>' . esc_html__('Nothing takes points away.', 'draco-insomnis') . '</p>';
        }
        $unchecked = ['guardia' => __('Guardia has no baseline yet', 'draco-insomnis'), 'exposure' => __('what the site shows to the web', 'draco-insomnis'), 'core' => __('WordPress updates', 'draco-insomnis'), 'vulns' => __('known vulnerabilities (switch the check on in Integrity)', 'draco-insomnis')];
        if ($s['unchecked'] !== []) {
            /* translators: %s: list of things */
            echo '<p class="description">' . esc_html(sprintf(__('Not checked, so not counted: %s.', 'draco-insomnis'), implode('; ', array_map(static fn (string $k): string => $unchecked[$k] ?? $k, $s['unchecked'])))) . '</p>';
        }
        $history = PostureFacts::history();
        if (count($history) > 1) {
            /* translators: %s: scores, oldest first */
            echo '<p class="description">' . esc_html(sprintf(__('Last scores: %s', 'draco-insomnis'), implode(' → ', array_map(static fn (array $h): string => (string) $h['score'], $history)))) . '</p>';
        }
        Brand::cardEnd();
    }

    /** @return array{0: string, 1: string} the sentence and where it is fixed */
    private static function cause(string $key, int $n): array
    {
        $integrity = admin_url('admin.php?page=' . Admin::SLUG);
        $branch = PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION;
        $map = [
            Posture::MFA_OFF => [__('Administrators log in with the password only', 'draco-insomnis'), admin_url('admin.php?page=draco-insomnis-login')],
            /* translators: %d: number of administrators */
            Posture::NO_BACKUP_CODES => [sprintf(__('Administrators who use the login app but have no backup codes left: %d', 'draco-insomnis'), $n), admin_url('users.php?page=' . \DracoInsomnis\Login\AppScreen::SLUG)],
            /* translators: %d: number of administrators */
            Posture::NEW_ADMINS => [sprintf(__('New administrators nobody has looked at: %d', 'draco-insomnis'), $n), $integrity . '#draco-findings'],
            /* translators: %d: number of findings */
            Posture::CRITICAL => [sprintf(__('Critical findings open: %d', 'draco-insomnis'), $n), $integrity . '#draco-findings'],
            /* translators: %d: number of findings */
            Posture::HIGH => [sprintf(__('High findings open: %d', 'draco-insomnis'), $n), $integrity . '#draco-findings'],
            /* translators: %d: number of findings */
            Posture::MEDIUM => [sprintf(__('Medium findings open: %d', 'draco-insomnis'), $n), $integrity . '#draco-findings'],
            Exposure::ENV => [__('A .env file can be read from the web', 'draco-insomnis'), $integrity . '#draco-findings'],
            Exposure::GIT => [__('The .git folder can be read from the web', 'draco-insomnis'), $integrity . '#draco-findings'],
            Posture::SECRET_COPY => [__('A copy of wp-config.php or of the database can be downloaded: it holds the database password', 'draco-insomnis'), $integrity . '#draco-findings'],
            Exposure::BACKUP => [__('A copy or an archive can be downloaded', 'draco-insomnis'), $integrity . '#draco-findings'],
            Exposure::LISTING => [__('A folder lists its files to anyone', 'draco-insomnis'), $integrity . '#draco-findings'],
            Exposure::USERS => [__('User names can be listed from outside', 'draco-insomnis'), $integrity . '#draco-findings'],
            Exposure::VERSION => [__('The site says which versions it runs', 'draco-insomnis'), $integrity . '#draco-findings'],
            /* translators: %s: PHP version, such as 8.1 */
            Posture::PHP_EOL => [sprintf(__('PHP %s no longer gets security updates: choose a newer one in your hosting panel', 'draco-insomnis'), $branch), ''],
            Posture::CORE_UPDATE => [__('A WordPress update is waiting', 'draco-insomnis'), admin_url('update-core.php')],
            /* translators: %d: number of plugins and themes */
            Posture::VULN_CRITICAL => [sprintf(__('Installed plugins or themes with a critical known vulnerability: %d', 'draco-insomnis'), $n), $integrity . '#draco-advisories'],
            Posture::NO_HTTPS => [__('The site\'s address is not HTTPS', 'draco-insomnis'), admin_url('options-general.php')],
        ];

        return $map[$key] ?? [$key, ''];
    }
}
