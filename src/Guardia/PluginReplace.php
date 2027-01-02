<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

defined('ABSPATH') || exit;

/**
 * Replaces a modified file of a wordpress.org plugin with the official copy of the installed release
 * (docs/adr/0004), as CoreReplace does for WordPress itself. The modified file is kept in quarantine
 * first, so it can be put back.
 *
 * The copy comes from the release's folder in plugins.svn.wordpress.org («source» in the checksums) and
 * is used only if its SHA-256 is one the checksums give for that file. Nothing about the site is sent.
 */
final class PluginReplace
{
    public const NO_SUMS = 'no_sums';
    public const NOT_OFFICIAL = 'not_official';
    public const DOWNLOAD_FAILED = 'download_failed';
    public const WRITE_FAILED = 'write_failed';
    /** The plugin publishes the fingerprints of its files, not the files one by one (docs/adr/0025). */
    public const NO_COPY = 'no_copy';

    public static function run(int $itemId, int $userId): string
    {
        $item = Store::item($itemId);
        if ($item === null || (string) $item['kind'] !== Diff::PLUGIN_FILE) {
            return Quarantine::NOT_ALLOWED;
        }
        [$slug, $path] = self::split((string) $item['item_key']);
        $sums = $slug !== '' ? self::sumsFor($slug) : null;
        if ($sums === null || !isset($sums['files'][$path])) {
            return self::NO_SUMS;
        }
        if ((string) $sums['source'] === '') {
            return self::NO_COPY;
        }
        $official = null;
        foreach ($sums['sources'] ?? [$sums['source']] as $source) {
            $official = self::download((string) $source, $path, $sums['files'][$path]);
            if (is_string($official)) {
                break;
            }
        }
        if (!is_string($official)) {
            return $official === null ? self::DOWNLOAD_FAILED : self::NOT_OFFICIAL;
        }
        $accepted = $sums['files'][$path];

        return Quarantine::put($itemId, $userId, Remediation::REPLACE_PLUGIN, static function (string $file, int $perms) use ($official, $accepted): string {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- WP_Filesystem may ask for FTP credentials
            if (@file_put_contents($file, $official, LOCK_EX) === false || !in_array((string) hash_file('sha256', $file), $accepted, true)) {
                return self::WRITE_FAILED;
            }
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- the permissions the file had
            @chmod($file, QuarantineEntry::restorePerms($perms));

            return Quarantine::OK;
        });
    }

    /** True when the file at $file is the official one for «slug/path» in the installed release. */
    public static function isOfficial(string $key, string $file): bool
    {
        [$slug, $path] = self::split($key);
        $sums = $slug !== '' ? self::sumsFor($slug) : null;

        return $sums !== null && isset($sums['files'][$path]) && is_file($file) && in_array((string) hash_file('sha256', $file), $sums['files'][$path], true);
    }

    /** @return array{0: string, 1: string} the plugin's folder and the path inside it */
    private static function split(string $key): array
    {
        $slash = strpos($key, '/');

        return $slash === false ? ['', ''] : [substr($key, 0, $slash), substr($key, $slash + 1)];
    }

    /** @return array{source: string, files: array<string, list<string>>}|null */
    private static function sumsFor(string $slug): ?array
    {
        $version = PluginCheck::version($slug);
        $sums = $version !== '' ? PluginCheck::sums($slug, $version) : PluginCheck::UNKNOWN;

        return is_array($sums) ? $sums : null;
    }

    /**
     * The official content of one file, false when what came back is not it, null when it could not
     * be downloaded.
     *
     * @param list<string> $accepted
     * @return string|false|null
     */
    private static function download(string $source, string $path, array $accepted)
    {
        $url = PluginFiles::officialUrl($source, $path);
        if ($url === '') {
            return null;
        }
        $res = wp_safe_remote_get($url, ['timeout' => 20, 'user-agent' => 'Draco-Insomnis']);
        if (is_wp_error($res) || (int) wp_remote_retrieve_response_code($res) !== 200) {
            return null;
        }
        $body = (string) wp_remote_retrieve_body($res);

        return in_array(hash('sha256', $body), $accepted, true) ? $body : false;
    }
}
