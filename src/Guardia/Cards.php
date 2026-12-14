<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

use DracoInsomnis\Admin\Brand;
use DracoInsomnis\Core\Clam;
use DracoInsomnis\Firewall\Uploads;

defined('ABSPATH') || exit;

/**
 * Two cards of Integrity (docs/adr/0012): the other sites the pages load from, with the report-only
 * content policy switch, and the state of ClamAV on this server.
 */
final class Cards
{
    /** Signatures older than this many days are worth a warning. */
    public const OLD_SIGNATURES_DAYS = 3;

    /** @param callable(string): string $form opens a form of Integrity for one action */
    public static function thirdParties(callable $form): void
    {
        $list = ThirdParties::all();
        $on = ThirdParties::cspOn();
        echo '<div id="draco-third-parties"></div>';
        Brand::card('admin-site-alt3', __('Third parties', 'draco-insomnis'), __('The other sites your pages load code, frames and styles from, as the scans found them. With reports on, visitors\' browsers also report a site that is not on this list. Nothing is blocked. Anybody can send such a report, so check a reported site before you trust it.', 'draco-insomnis'), Brand::pill($on ? __('Reports on', 'draco-insomnis') : __('Reports off', 'draco-insomnis'), $on ? 'on' : 'off'));
        echo $form('csp'); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- form() escapes
        Brand::toggle('csp', $on, __('Ask visitors\' browsers to report new sites', 'draco-insomnis'), __('Public pages ask visitors\' browsers to tell this site when a page loads from a site not on this list. Nothing is blocked and pages look the same. Not sent when the server or another plugin already sets such a policy.', 'draco-insomnis'));
        echo '<p style="margin-top:8px">';
        submit_button(__('Save', 'draco-insomnis'), 'secondary', 'submit', false);
        echo '</p></form>';
        $kinds = ['script' => __('code', 'draco-insomnis'), 'frame' => __('frames', 'draco-insomnis'), 'style' => __('styles', 'draco-insomnis'), 'connect' => __('connections', 'draco-insomnis')];
        echo '<div class="draco-table-wrap"><table class="widefat striped draco-table"><thead><tr><th>' . esc_html__('Site', 'draco-insomnis') . '</th><th>' . esc_html__('What', 'draco-insomnis') . '</th><th>' . esc_html__('Seen by', 'draco-insomnis') . '</th><th>' . esc_html__('First seen (UTC)', 'draco-insomnis') . '</th><th>' . esc_html__('Last seen (UTC)', 'draco-insomnis') . '</th></tr></thead><tbody>';
        foreach ($list as $host => $h) {
            $what = implode(', ', array_map(static fn (string $k): string => $kinds[$k] ?? $k, $h['kinds']));
            if ($h['via'] === 'scan') {
                $by = __('Vigía\'s scan', 'draco-insomnis');
            } else {
                /* translators: %d: number of reports */
                $by = sprintf(__('visitors\' browsers (reports: %d)', 'draco-insomnis'), $h['n']);
            }
            echo '<tr><td><code>' . esc_html($host) . '</code></td><td>' . esc_html($what) . '</td><td>' . ($h['via'] === 'scan' ? esc_html($by) : Brand::pill($by, 'warn')) . '</td><td>' . esc_html(gmdate('Y-m-d H:i', $h['first'])) . '</td><td>' . esc_html(gmdate('Y-m-d H:i', $h['last'])) . '</td></tr>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- pill escapes
        }
        if ($list === []) {
            Brand::emptyRow(5, __('No other site yet. The next scan reads the pages.', 'draco-insomnis'));
        }
        echo '</tbody></table></div>';
        Brand::cardEnd();
    }

    public static function clam(): void
    {
        $mode = Uploads::mode();
        $socket = defined('DRACO_CLAMD_SOCKET') ? (string) constant('DRACO_CLAMD_SOCKET') : '';
        $clam = new Clam($socket, 1.0);
        $up = $clam->address() !== '' && $clam->ping();
        $v = $up ? $clam->version() : null;
        $modes = ['off' => __('off', 'draco-insomnis'), 'log' => __('record', 'draco-insomnis'), 'block' => __('block', 'draco-insomnis')];
        /* translators: %s: mode, such as «record» */
        $pill = Brand::pill(sprintf(__('Uploads: %s', 'draco-insomnis'), $modes[$mode]), $mode === 'block' ? 'on' : ($mode === 'log' ? 'log' : 'off'));
        Brand::card('shield', __('Antivirus (ClamAV)', 'draco-insomnis'), __('Files uploaded to the site go through ClamAV before WordPress handles them, when the server runs it. Nothing leaves the server.', 'draco-insomnis'), $pill);
        echo '<ul style="margin:0 0 0 18px;list-style:disc">';
        if (!$up) {
            echo '<li>' . esc_html__('No ClamAV answers on this server. That is normal on shared hosting.', 'draco-insomnis') . '</li>';
            echo '<li>' . esc_html__('Where the server runs clamd, add this line to wp-config.php to check uploads (use «block» instead of «log» to refuse infected files):', 'draco-insomnis') . ' <code>define(\'DRACO_CLAM_MODE\', \'log\');</code></li>';
        } else {
            /* translators: %s: address, such as unix:///var/run/clamav/clamd.ctl */
            echo '<li>' . esc_html(sprintf(__('clamd answers at %s.', 'draco-insomnis'), $clam->address())) . '</li>';
            if ($v !== null && ($v['signatures'] === '' || $v['date'] <= 0)) {
                /* translators: %s: engine version */
                echo '<li>' . esc_html(sprintf(__('Engine %s · it does not say which signatures it has loaded.', 'draco-insomnis'), $v['engine'])) . '</li>';
            } elseif ($v !== null) {
                /* translators: 1: engine version, 2: signature version, 3: date */
                echo '<li>' . esc_html(sprintf(__('Engine %1$s · signatures %2$s of %3$s', 'draco-insomnis'), $v['engine'], $v['signatures'], gmdate('Y-m-d', $v['date']))) . '</li>';
                $days = $v['date'] > 0 ? intdiv(time() - $v['date'], DAY_IN_SECONDS) : 0;
                if ($days > self::OLD_SIGNATURES_DAYS) {
                    // Only past OLD_SIGNATURES_DAYS (3), so the number is never 1.
                    /* translators: %d: days, always more than 3 */
                    echo '<li>' . Brand::pill(sprintf(__('Signatures %d days old: check freshclam', 'draco-insomnis'), $days), 'warn') . '</li>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- pill escapes
                }
            }
            if ($mode === 'off') {
                echo '<li>' . esc_html__('ClamAV runs here, but uploads are not checked. Add this line to wp-config.php to check them:', 'draco-insomnis') . ' <code>define(\'DRACO_CLAM_MODE\', \'log\');</code></li>';
            }
        }
        $texts = [
            /* translators: %s: signature, file and date of the last malware found */
            'clam:upload' => __('Last malware found: %s', 'draco-insomnis'),
            /* translators: %s: the error and its date */
            'clam:error' => __('Last error: %s', 'draco-insomnis'),
        ];
        foreach ($texts as $endpoint => $text) {
            $rows = \DracoInsomnis\Shield\Store::recentWhere($endpoint, 1);
            if ($rows === []) {
                continue;
            }
            $f = json_decode((string) ($rows[0]['fields'] ?? ''), true);
            $f = is_array($f) ? $f : [];
            $what = trim((string) ($f['signature'] ?? '') . ' · ' . (string) ($f['file'] ?? ''), ' ·') . ' · ' . substr((string) $rows[0]['created_at'], 0, 16) . ' UTC';
            echo '<li>' . esc_html(sprintf($text, $what)) . '</li>';
        }
        echo '</ul>';
        Brand::cardEnd();
    }
}
