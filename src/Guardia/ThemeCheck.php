<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

defined('ABSPATH') || exit;

/**
 * Every installed theme against its release on wordpress.org (docs/adr/0011, docs/adr/0012).
 *
 * Only the theme's slug and version are sent, in the address of its ZIP. The SHA-256 of each file of the
 * release are kept on disk per theme and version (and «not on wordpress.org» for a week), so a release is
 * downloaded once. A theme wordpress.org does not have is watched by its own files instead.
 */
final class ThemeCheck
{
    public const UNKNOWN = 'unknown';
    private const SNIFF = 262144;
    private const MAX_FILES = 5000;

    /** @var array<string, array<string, list<string>>|string> */
    private static array $sums = [];

    /** Installed themes compared in one scan, at most (docs/adr/0012). */
    public const MAX_THEMES = 30;

    /**
     * Every installed theme (docs/adr/0012): the active theme and its parent first, then the switched-off
     * ones, whose PHP files can still be opened from the web.
     *
     * @return list<array{slug: string, version: string, active: bool}>
     */
    public static function themes(): array
    {
        $out = [];
        $seen = [];
        $add = static function (string $slug, bool $active) use (&$out, &$seen): void {
            if ($slug === '' || isset($seen[$slug]) || count($out) >= self::MAX_THEMES) {
                return;
            }
            $theme = wp_get_theme($slug);
            if ($theme->exists() && is_dir(self::root() . '/' . $slug)) {
                $seen[$slug] = true;
                $out[] = ['slug' => $slug, 'version' => (string) $theme->get('Version'), 'active' => $active];
            }
        };
        foreach (array_unique([(string) get_stylesheet(), (string) get_template()]) as $slug) {
            $add($slug, true);
        }
        $rest = array_map('strval', array_keys(wp_get_themes()));
        sort($rest);
        foreach ($rest as $slug) {
            $add($slug, false);
        }

        return $out;
    }

    public static function root(): string
    {
        return untrailingslashit(wp_normalize_path((string) get_theme_root()));
    }

    /** The installed version of the theme in folder $slug, or ''. */
    public static function version(string $slug): string
    {
        foreach (self::themes() as $t) {
            if ($t['slug'] === $slug) {
                return $t['version'];
            }
        }

        return '';
    }

    /**
     * The checksums of one release: path => [SHA-256], UNKNOWN, or why they could not be read.
     *
     * @return array<string, list<string>>|string
     */
    public static function sums(string $slug, string $version)
    {
        $id = $slug . '@' . $version;
        if (isset(self::$sums[$id])) {
            return self::$sums[$id];
        }
        $url = ThemeFiles::zipUrl($slug, $version);
        if ($url === '') {
            return self::$sums[$id] = self::UNKNOWN;
        }
        $file = self::cacheFile($slug, $version);
        if (is_readable($file)) {
            $cached = (string) file_get_contents($file);
            if ($cached === self::UNKNOWN && filemtime($file) > time() - WEEK_IN_SECONDS) {
                return self::$sums[$id] = self::UNKNOWN;
            }
            $parsed = ThemeFiles::parse($cached, $slug);
            if ($parsed !== null) {
                return self::$sums[$id] = $parsed;
            }
        }
        $entries = self::zipEntries($url);
        if (is_string($entries)) {
            return $entries; // not kept: the next scan asks again
        }
        if ($entries === null) {
            self::keep($slug, $file, self::UNKNOWN);

            return self::$sums[$id] = self::UNKNOWN;
        }
        $parsed = ThemeFiles::sums(array_map(static fn (string $c): string => hash('sha256', $c), $entries), $slug);
        if ($parsed === null) {
            return __('wordpress.org sent a theme ZIP Draco could not read.', 'draco-insomnis');
        }
        self::keep($slug, $file, ThemeFiles::encode($slug, $version, $parsed));

        return self::$sums[$id] = $parsed;
    }

    /** The official content of one file of the installed release, or null. */
    public static function official(string $slug, string $path): ?string
    {
        $version = self::version($slug);
        $entries = $version !== '' ? self::zipEntries(ThemeFiles::zipUrl($slug, $version)) : null;

        return is_array($entries) && isset($entries[$slug . '/' . $path]) ? $entries[$slug . '/' . $path] : null;
    }

    /**
     * Compares one theme's folder: with the release when there is one, by its own files otherwise.
     *
     * @param array<string, list<string>>|null $sums null for a theme not on wordpress.org
     * @param array<string, array{fp: string, danger?: bool}> $items
     * @param array<string, string> $labels
     * @param bool $active false for a switched-off theme, which its labels say (docs/adr/0012)
     */
    public static function compare(string $slug, ?array $sums, array &$items, array &$labels, bool $active = true): void
    {
        $root = self::root() . '/' . $slug;
        $actual = [];
        $php = [];
        $danger = [];
        try {
            $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($root, \FilesystemIterator::SKIP_DOTS));
            foreach ($it as $f) {
                if (count($actual) >= self::MAX_FILES) {
                    break;
                }
                $rel = ltrim(substr(wp_normalize_path($f->getPathname()), strlen($root)), '/');
                if (!$f->isFile() || $f->isLink() || !ThemeFiles::checked($rel)) {
                    continue;
                }
                $actual[$rel] = (string) hash_file('sha256', $f->getPathname());
                if (PluginFiles::isPhp($rel)) {
                    $php[] = $rel;
                    if ($sums === null || !isset($sums[$rel])) {
                        $head = @file_get_contents($f->getPathname(), false, null, 0, self::SNIFF);
                        $danger[$rel] = is_string($head) && Diff::dangerous($head);
                    }
                }
            }
        } catch (\Throwable) {
            // An unreadable folder: what was read so far is compared.
        }
        $found = $sums !== null
            ? PluginFiles::deviations($slug, $sums, $actual, $php, $danger, Diff::THEME_FILE)
            : ThemeFiles::own($slug, $actual, $danger);
        foreach ($found as $id => $item) {
            $items[$id] = $item;
            $fp = $item['fp'];
            $labels[$id] = Diff::keyOf($id) . ' · ' . ($fp === 'extra' ? __('not part of the theme', 'draco-insomnis') : (ThemeFiles::isOwn($fp) ? __('watched (theme not on wordpress.org)', 'draco-insomnis') : __('modified', 'draco-insomnis')))
                . ($active ? '' : ' · ' . __('inactive theme', 'draco-insomnis'));
        }
    }

    /** Forgets what was read in this request (tests). */
    public static function flush(): void
    {
        self::$sums = [];
    }

    /**
     * Every file of a release ZIP, by its name in the ZIP: the contents, null when wordpress.org does
     * not have it, or why it could not be read.
     *
     * @return array<string, string>|string|null
     */
    private static function zipEntries(string $url)
    {
        if ($url === '') {
            return null;
        }
        if (!function_exists('download_url')) {
            require_once ABSPATH . 'wp-admin/includes/file.php';
        }
        [$tmp, $heard] = WpOrg::listen($url, static fn () => download_url($url, 60));
        if (is_wp_error($tmp)) {
            if ($heard !== null && (int) wp_remote_retrieve_response_code($heard) === 404) {
                return null; // «not on wordpress.org», which the host's download plugin made an error of
            }
            $data = $tmp->get_error_data();
            $code = is_array($data) ? (int) ($data['code'] ?? 0) : (int) $data;

            return $code === 404 || $tmp->get_error_code() === 'http_404' ? null : $tmp->get_error_message();
        }
        try {
            return self::readZip((string) $tmp);
        } finally {
            wp_delete_file((string) $tmp);
        }
    }

    /** @return array<string, string>|string */
    private static function readZip(string $file)
    {
        $out = [];
        if (class_exists('ZipArchive')) {
            $zip = new \ZipArchive();
            if ($zip->open($file) !== true) {
                return __('wordpress.org sent a theme ZIP Draco could not read.', 'draco-insomnis');
            }
            for ($i = 0; $i < $zip->numFiles; $i++) {
                $name = (string) $zip->getNameIndex($i);
                if ($name !== '' && !str_ends_with($name, '/')) {
                    $out[$name] = (string) $zip->getFromIndex($i);
                }
            }
            $zip->close();

            return $out;
        }
        require_once ABSPATH . 'wp-admin/includes/class-pclzip.php';
        $zip = new \PclZip($file);
        $list = $zip->extract(PCLZIP_OPT_EXTRACT_AS_STRING);
        if (!is_array($list)) {
            return __('wordpress.org sent a theme ZIP Draco could not read.', 'draco-insomnis');
        }
        foreach ($list as $f) {
            if (empty($f['folder'])) {
                $out[(string) $f['filename']] = (string) $f['content'];
            }
        }

        return $out;
    }

    private static function keep(string $slug, string $file, string $content): void
    {
        if (!wp_mkdir_p(dirname($file))) {
            return;
        }
        foreach ((array) glob(dirname($file) . '/theme-' . $slug . '@*.json') as $old) {
            wp_delete_file((string) $old);
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Draco's own cache file, as the plugin checksums
        @file_put_contents($file, $content);
    }

    private static function cacheFile(string $slug, string $version): string
    {
        $up = wp_upload_dir(null, false);

        return wp_normalize_path(trailingslashit((string) $up['basedir']) . 'draco-insomnis/theme-' . $slug . '@' . sanitize_file_name($version) . '.json');
    }
}
