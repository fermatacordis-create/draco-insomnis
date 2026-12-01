<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

defined('ABSPATH') || exit;

/**
 * Replaces a modified file of a wordpress.org theme with the copy in the installed release's ZIP
 * (docs/adr/0011), as PluginReplace does for plugins. The modified file is kept in quarantine first.
 * The copy is used only if its SHA-256 is the one kept for that file when the release was first read.
 */
final class ThemeReplace
{
    public static function run(int $itemId, int $userId): string
    {
        $item = Store::item($itemId);
        if ($item === null || (string) $item['kind'] !== Diff::THEME_FILE) {
            return Quarantine::NOT_ALLOWED;
        }
        [$slug, $path] = self::split((string) $item['item_key']);
        $sums = $slug !== '' ? self::sumsFor($slug) : null;
        if ($sums === null || !isset($sums[$path])) {
            return PluginReplace::NO_SUMS;
        }
        $official = ThemeCheck::official($slug, $path);
        if ($official === null) {
            return PluginReplace::DOWNLOAD_FAILED;
        }
        $accepted = $sums[$path];
        if (!in_array(hash('sha256', $official), $accepted, true)) {
            return PluginReplace::NOT_OFFICIAL;
        }

        return Quarantine::put($itemId, $userId, Remediation::REPLACE_PLUGIN, static function (string $file, int $perms) use ($official, $accepted): string {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- WP_Filesystem may ask for FTP credentials
            if (@file_put_contents($file, $official, LOCK_EX) === false || !in_array((string) hash_file('sha256', $file), $accepted, true)) {
                return PluginReplace::WRITE_FAILED;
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

        return $sums !== null && isset($sums[$path]) && is_file($file) && in_array((string) hash_file('sha256', $file), $sums[$path], true);
    }

    /** @return array{0: string, 1: string} */
    private static function split(string $key): array
    {
        $slash = strpos($key, '/');

        return $slash === false ? ['', ''] : [substr($key, 0, $slash), substr($key, $slash + 1)];
    }

    /** @return array<string, list<string>>|null */
    private static function sumsFor(string $slug): ?array
    {
        $version = ThemeCheck::version($slug);
        $sums = $version !== '' ? ThemeCheck::sums($slug, $version) : ThemeCheck::UNKNOWN;

        return is_array($sums) ? $sums : null;
    }
}
