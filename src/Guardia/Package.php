<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

defined('ABSPATH') || exit;

/**
 * The copy of a quarantined file an administrator downloads before deleting it for good, and the
 * deletion itself (docs/adr/0002).
 *
 * The ZIP holds the file as it was (files/<path>), Guardia's history of the item (observations.json)
 * and manifest.json with where it came from and the SHA-256 of everything in the ZIP. «Delete for good»
 * is offered only once that ZIP was downloaded by the same administrator, within the hour; when
 * Draco's login MFA applies to that administrator, it also asks for a code sent by e-mail. The file is
 * then removed; its record stays in the quarantine folder as «…deleted.json».
 */
final class Package
{
    public const ACTION = 'draco_guardia_package';
    private const DOWNLOADED = 'draco_guardia_pkg_';
    private const CODE = 'draco_guardia_del_';
    private const CODE_TTL = 900;
    private const CODE_TRIES = 5;

    public const OK = 'ok';
    public const NOT_DOWNLOADED = 'not_downloaded';
    public const CODE_SENT = 'code_sent';
    public const CODE_WRONG = 'code_wrong';
    public const CODE_EXPIRED = 'code_expired';
    public const NO_ZIP = 'no_zip';

    public static function register(): void
    {
        add_action('admin_post_' . self::ACTION, [self::class, 'download']);
    }

    public static function url(string $name): string
    {
        return wp_nonce_url(admin_url('admin-post.php?action=' . self::ACTION . '&entry=' . rawurlencode($name)), self::ACTION . $name);
    }

    public static function downloaded(string $name, int $userId): bool
    {
        return get_transient(self::DOWNLOADED . md5($userId . '|' . $name)) !== false;
    }

    /** Streams the ZIP of one quarantined file. */
    public static function download(): void
    {
        if (!current_user_can('manage_options')) {
            wp_die(esc_html__('You are not allowed to do this.', 'draco-insomnis'), 403);
        }
        $name = (string) preg_replace('/[^0-9a-f-]/', '', (string) wp_unslash($_GET['entry'] ?? '')); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- reduced to digits, hex and dashes
        check_admin_referer(self::ACTION . $name);
        $entry = Quarantine::entry($name);
        if ($entry === null) {
            wp_die(esc_html__('That file is no longer in quarantine.', 'draco-insomnis'), 404);
        }
        $zip = self::build($name, $entry);
        if ($zip === '') {
            wp_die(esc_html__('This server cannot make ZIP files (the PHP zip extension is missing).', 'draco-insomnis'), 500);
        }
        set_transient(self::DOWNLOADED . md5(get_current_user_id() . '|' . $name), 1, HOUR_IN_SECONDS);
        \DracoInsomnis\Shield\Store::ensureTables();
        \DracoInsomnis\Shield\Store::log('0.0.0.0', '0.0.0.0', 'guardia:package', ['score' => 0, 'verdict' => 'human', 'reasons' => ['guardia']], '', ['item' => $entry['kind'] . '|' . $entry['key'], 'user' => get_current_user_id(), 'sha256' => $entry['sha256']]);
        nocache_headers();
        header('Content-Type: application/zip');
        header('Content-Disposition: attachment; filename="draco-quarantine-' . sanitize_file_name(basename($entry['key'])) . '-' . substr($entry['sha256'], 0, 12) . '.zip"');
        header('Content-Length: ' . (string) filesize($zip));
        readfile($zip); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_readfile -- a temporary ZIP, sent as is
        wp_delete_file($zip);
        exit;
    }

    /**
     * Builds the ZIP in a temporary file; '' when ZIP files cannot be made here.
     *
     * @param array<string, mixed> $entry
     */
    private static function build(string $name, array $entry): string
    {
        if (!class_exists(\ZipArchive::class)) {
            return '';
        }
        $file = (string) file_get_contents(Quarantine::dir(false) . '/' . $name . QuarantineEntry::SUFFIX);
        $history = [];
        $item = Store::item((int) $entry['item']);
        if ($item !== null && hash_equals((string) $item['item_hash'], (string) $entry['item_hash'])) {
            $history = Store::history((int) $entry['item']);
        }
        $contents = [
            'files/' . $entry['key'] => $file,
            'observations.json' => (string) wp_json_encode($history, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES),
        ];
        global $wp_version;
        $manifest = QuarantineEntry::manifest($entry, $contents, ['draco' => defined('DRACO_INSOMNIS_VERSION') ? (string) DRACO_INSOMNIS_VERSION : '', 'wordpress' => (string) $wp_version], gmdate('Y-m-d H:i:s'));
        $tmp = wp_tempnam('draco-quarantine.zip');
        $zip = new \ZipArchive();
        if ($tmp === '' || $zip->open($tmp, \ZipArchive::OVERWRITE) !== true) {
            return '';
        }
        $zip->addFromString('manifest.json', (string) wp_json_encode($manifest, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
        foreach ($contents as $path => $content) {
            $zip->addFromString($path, $content);
        }
        $zip->close();

        return $tmp;
    }

    /** True when deleting needs an e-mail code for this administrator (Draco's login MFA applies to them). */
    public static function needsCode(\WP_User $user): bool
    {
        return \DracoInsomnis\Login\Mfa::active() && \DracoInsomnis\Login\Mfa::requiredFor($user);
    }

    /** Sends the code that confirms deleting $name. */
    public static function sendCode(string $name, \WP_User $user): string
    {
        if (!self::downloaded($name, (int) $user->ID)) {
            return self::NOT_DOWNLOADED;
        }
        $code = \DracoInsomnis\Login\Challenge::newCode();
        set_transient(self::CODE . $user->ID, ['entry' => $name, 'hash' => \DracoInsomnis\Login\Challenge::hash($code), 'tries' => 0], self::CODE_TTL);

        return \DracoInsomnis\Login\Mfa::send($user, $code, (string) $user->user_email, 'guardia_delete') ? self::CODE_SENT : Quarantine::MOVE_FAILED;
    }

    /** Deletes a quarantined file for good, after the download and, when it applies, the code. */
    public static function delete(string $name, \WP_User $user, string $code): string
    {
        if (!self::downloaded($name, (int) $user->ID)) {
            return self::NOT_DOWNLOADED;
        }
        if (self::needsCode($user)) {
            $row = get_transient(self::CODE . $user->ID);
            if (!is_array($row) || ($row['entry'] ?? '') !== $name) {
                return self::CODE_EXPIRED;
            }
            $row['tries'] = (int) $row['tries'] + 1;
            if ($row['tries'] > self::CODE_TRIES) {
                delete_transient(self::CODE . $user->ID);

                return self::CODE_EXPIRED;
            }
            set_transient(self::CODE . $user->ID, $row, self::CODE_TTL);
            if (preg_match('/^\d{6}$/', $code) !== 1 || !hash_equals((string) $row['hash'], \DracoInsomnis\Login\Challenge::hash($code))) {
                return self::CODE_WRONG;
            }
            delete_transient(self::CODE . $user->ID);
        }
        $done = Quarantine::delete($name, (int) $user->ID);
        if ($done === Quarantine::OK) {
            delete_transient(self::DOWNLOADED . md5($user->ID . '|' . $name));
        }

        return $done;
    }
}
