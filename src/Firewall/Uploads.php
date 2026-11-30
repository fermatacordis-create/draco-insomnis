<?php

declare(strict_types=1);

namespace DracoInsomnis\Firewall;

use DracoInsomnis\Core\Clam;
use DracoInsomnis\Core\Firewall;
use DracoInsomnis\Core\UploadScan;
use DracoInsomnis\WpHost;

defined('ABSPATH') || exit;

/**
 * Uploaded files through ClamAV before WordPress or a plugin handles them (docs/adr/0008). Only where the
 * server runs clamd (a VPS, the owner's own machine): on shared hosting there is none, so it is switched
 * on in wp-config.php, not on a screen that would offer what most sites cannot have:
 *
 *   define('DRACO_CLAM_MODE', 'log');   // or 'block'
 *   define('DRACO_CLAMD_SOCKET', '');   // optional: a path or tcp://host:port; '' finds it
 *
 * Every upload is checked, also those of editors and administrators: a stolen account uploads too.
 * If clamd does not answer, the upload goes through.
 */
final class Uploads
{
    public static function mode(): string
    {
        $mode = defined('DRACO_CLAM_MODE') ? (string) constant('DRACO_CLAM_MODE') : 'off';

        return in_array($mode, ['log', 'block'], true) ? $mode : 'off';
    }

    public static function boot(): void
    {
        // phpcs:disable WordPress.Security.NonceVerification.Missing -- runs before any handler: only the temporary files PHP made (is_uploaded_file) are read, each handler checks its own nonce
        if (self::mode() === 'off' || empty($_FILES) || (defined('WP_CLI') && WP_CLI)) {
            return;
        }
        $socket = defined('DRACO_CLAMD_SOCKET') ? (string) constant('DRACO_CLAMD_SOCKET') : '';
        if (self::check(self::mode(), $socket, UploadScan::files($_FILES)) === null) {
            return;
        }
        // phpcs:enable WordPress.Security.NonceVerification.Missing
        WpHost::earlyTranslations();
        nocache_headers();
        status_header(403);
        header('Content-Type: text/html; charset=UTF-8');
        header('X-Robots-Tag: noindex, nofollow');
        $page = Firewall::page(
            __('File not accepted', 'draco-insomnis'),
            __('The antivirus of this server found malware in a file you sent, so it was not accepted. If you think this is a mistake, tell the owner of the site what you were sending:', 'draco-insomnis'),
            'clam',
            Review::form('clam')
        );
        echo $page; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- every text is escaped inside Firewall::page()
        exit;
    }

    /**
     * The scan itself: what clamd found is written down; in "block" mode the first infected file comes back.
     *
     * @param list<array{field: string, name: string, tmp: string, size: int}> $files
     * @return array{name: string, signature: string}|null
     */
    public static function check(string $mode, string $socket, array $files): ?array
    {
        return (new UploadScan(WpHost::get(), new Clam($socket)))->check(WpHost::request(), $mode, $files);
    }
}
