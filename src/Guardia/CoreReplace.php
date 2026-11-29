<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

defined('ABSPATH') || exit;

/**
 * Replaces a modified WordPress core file with the official copy of the installed release
 * (docs/adr/0002). The modified file is kept in quarantine first, so it can be put back.
 *
 * The official copy comes from core.svn.wordpress.org and is used only if its MD5 is the one the
 * official checksums (api.wordpress.org, the same ones Guardia compares with) give for that file in
 * this release and language. Nothing about the site is sent: only the release number and the file's
 * path, in the address.
 */
final class CoreReplace
{
    public const NO_SUMS = 'no_sums';
    public const NOT_OFFICIAL = 'not_official';
    public const DOWNLOAD_FAILED = 'download_failed';
    public const WRITE_FAILED = 'write_failed';

    public static function run(int $itemId, int $userId): string
    {
        $item = Store::item($itemId);
        if ($item === null || (string) $item['kind'] !== Diff::CORE) {
            return Quarantine::NOT_ALLOWED;
        }
        $key = (string) $item['item_key'];
        $sums = CoreFiles::sums();
        if ($sums === null || !isset($sums[$key])) {
            return self::NO_SUMS;
        }
        // Download and check before touching anything on the site.
        $official = self::download($key, (string) $sums[$key]);
        if (!is_string($official)) {
            return $official === null ? self::DOWNLOAD_FAILED : self::NOT_OFFICIAL;
        }

        return Quarantine::put($itemId, $userId, Remediation::REPLACE_CORE, static function (string $path, int $perms) use ($official, $sums, $key): string {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- WP_Filesystem may ask for FTP credentials
            if (@file_put_contents($path, $official, LOCK_EX) === false || md5_file($path) !== $sums[$key]) {
                return self::WRITE_FAILED;
            }
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- the permissions the file had
            @chmod($path, QuarantineEntry::restorePerms($perms));

            return Quarantine::OK;
        });
    }

    /** True when the file at $path is the official one for $key in this release. */
    public static function isOfficial(string $key, string $path): bool
    {
        $sums = CoreFiles::sums();

        return $sums !== null && isset($sums[$key]) && is_file($path) && hash_equals((string) $sums[$key], (string) md5_file($path));
    }

    /**
     * The official content of a core file, false when what came back is not it, null when it could not
     * be downloaded.
     *
     * @return string|false|null
     */
    private static function download(string $key, string $md5)
    {
        global $wp_version;
        $url = CoreFiles::officialUrl((string) $wp_version, $key);
        if ($url === '') {
            return null;
        }
        $res = wp_safe_remote_get($url, ['timeout' => 20, 'user-agent' => 'Draco-Insomnis']);
        if (is_wp_error($res) || (int) wp_remote_retrieve_response_code($res) !== 200) {
            return null;
        }
        $body = (string) wp_remote_retrieve_body($res);

        return hash_equals($md5, md5($body)) ? $body : false;
    }
}
