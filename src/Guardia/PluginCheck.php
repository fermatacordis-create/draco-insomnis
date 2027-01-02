<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

defined('ABSPATH') || exit;

/**
 * Installed plugins against their official checksums on wordpress.org (docs/adr/0004).
 *
 * Only the plugin's slug and version are sent, in the address. The answer is kept on disk per plugin
 * and version (and «not on wordpress.org» for a week), so a plugin is asked about once per release. A
 * plugin wordpress.org does not know (premium, custom, a fork) is «not checked», never suspicious.
 * The few that publish the same list themselves are asked there instead (PluginFiles::OWN, docs/adr/0025);
 * a version whose list is not published (404) is «not checked» too.
 */
final class PluginCheck
{
    /** The answer for a plugin wordpress.org does not know. */
    public const UNKNOWN = 'unknown';
    /** Bytes of each extra PHP file read to look for dangerous calls. */
    private const SNIFF = 262144;
    /** Files read per plugin, at most (a plugin with more is compared up to here). */
    private const MAX_FILES = 20000;

    /** @var array<string, array{source: string, files: array<string, list<string>>}|string> answers read in this request */
    private static array $sums = [];

    /**
     * The installed plugins that live in a folder, with their version.
     *
     * @return list<array{slug: string, version: string, file: string}>
     */
    public static function plugins(): array
    {
        if (!function_exists('get_plugins')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }
        $out = [];
        foreach (get_plugins() as $file => $data) {
            $slug = PluginFiles::slugOf((string) $file);
            $version = (string) ($data['Version'] ?? '');
            if ($slug !== '' && $version !== '' && is_dir(WP_PLUGIN_DIR . '/' . $slug)) {
                $out[] = ['slug' => $slug, 'version' => $version, 'file' => (string) $file];
            }
        }

        return $out;
    }

    /** The installed version of the plugin in folder $slug, or ''. */
    public static function version(string $slug): string
    {
        foreach (self::plugins() as $p) {
            if ($p['slug'] === $slug) {
                return $p['version'];
            }
        }

        return '';
    }

    /**
     * The official checksums of one release: the parsed answer, UNKNOWN, or why it could not be read.
     *
     * @return array{source: string, sources: list<string>, files: array<string, list<string>>}|string
     */
    public static function sums(string $slug, string $version)
    {
        $id = $slug . '@' . $version;
        if (isset(self::$sums[$id])) {
            return self::$sums[$id];
        }
        $url = PluginFiles::sumsUrl($slug, $version);
        if ($url === '') {
            return self::$sums[$id] = self::UNKNOWN;
        }
        $file = self::cacheFile($slug, $version);
        if (is_readable($file)) {
            $cached = (string) file_get_contents($file);
            if ($cached === self::UNKNOWN && filemtime($file) > time() - WEEK_IN_SECONDS) {
                return self::$sums[$id] = self::UNKNOWN;
            }
            $parsed = PluginFiles::parse($cached, $slug);
            if ($parsed !== null) {
                return self::$sums[$id] = $parsed;
            }
        }
        [$res, $heard] = WpOrg::listen($url, static fn () => wp_safe_remote_get($url, ['timeout' => 15, 'user-agent' => 'Draco-Insomnis']));
        if (is_wp_error($res) && $heard !== null) {
            $res = $heard; // wordpress.org did answer; the host's download plugin made an error of it
        }
        if (is_wp_error($res)) {
            return $res->get_error_message(); // not kept: next scan asks again
        }
        $code = (int) wp_remote_retrieve_response_code($res);
        $body = (string) wp_remote_retrieve_body($res);
        $parsed = $code === 200 ? PluginFiles::parse($body, $slug) : null;
        $own = PluginFiles::isOwn($slug);
        if ($code !== 200 && $code !== 404) {
            /* translators: 1: a web address such as downloads.notoriusvision.com, 2: HTTP status code */
            return $own ? sprintf(__('%1$s answered HTTP %2$d.', 'draco-insomnis'), (string) wp_parse_url($url, PHP_URL_HOST), $code)
                /* translators: %d: HTTP status code */
                : sprintf(__('wordpress.org answered HTTP %d.', 'draco-insomnis'), $code);
        }
        if ($code === 200 && $parsed === null) {
            // An answer Draco cannot read is not «not on wordpress.org»: nothing is kept, the next scan asks again.
            /* translators: %s: a web address such as downloads.notoriusvision.com */
            return $own ? sprintf(__('%s sent checksums Draco could not read.', 'draco-insomnis'), (string) wp_parse_url($url, PHP_URL_HOST))
                : __('wordpress.org sent checksums Draco could not read.', 'draco-insomnis');
        }
        self::keep($slug, $file, $parsed !== null ? $body : self::UNKNOWN);

        return self::$sums[$id] = $parsed ?? self::UNKNOWN;
    }

    /**
     * Compares one plugin's folder with its release; adds what differs to $items and $labels.
     *
     * @param array{source: string, files: array<string, list<string>>} $sums
     * @param array<string, array{fp: string, danger?: bool}> $items
     * @param array<string, string> $labels
     */
    public static function compare(string $slug, array $sums, array &$items, array &$labels): void
    {
        $root = wp_normalize_path(WP_PLUGIN_DIR . '/' . $slug);
        $actual = [];
        foreach ($sums['files'] as $path => $_) {
            if (PluginFiles::checked($path) && is_file($root . '/' . $path)) {
                $actual[$path] = (string) hash_file('sha256', $root . '/' . $path);
            }
        }
        $php = [];
        $danger = [];
        try {
            $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($root, \FilesystemIterator::SKIP_DOTS));
            foreach ($it as $f) {
                if (count($php) >= self::MAX_FILES) {
                    break;
                }
                if (!$f->isFile() || !PluginFiles::isPhp($f->getFilename())) {
                    continue;
                }
                $rel = ltrim(substr(wp_normalize_path($f->getPathname()), strlen($root)), '/');
                $php[] = $rel;
                if (!isset($sums['files'][$rel])) {
                    $head = @file_get_contents($f->getPathname(), false, null, 0, self::SNIFF);
                    $danger[$rel] = is_string($head) && Diff::dangerous($head);
                }
            }
        } catch (\Throwable) {
            // An unreadable folder: what was read so far is compared.
        }
        foreach (PluginFiles::deviations($slug, $sums['files'], $actual, $php, $danger) as $id => $item) {
            $items[$id] = $item;
            $labels[$id] = Diff::keyOf($id) . ' · ' . ($item['fp'] === 'extra' ? __('not part of the plugin', 'draco-insomnis') : __('modified', 'draco-insomnis'));
        }
    }

    /** Forgets what was read in this request (tests). */
    public static function flush(): void
    {
        self::$sums = [];
    }

    /** Keeps one answer, and drops the ones of other versions of the same plugin. */
    private static function keep(string $slug, string $file, string $content): void
    {
        if (!wp_mkdir_p(dirname($file))) {
            return;
        }
        foreach ((array) glob(dirname($file) . '/plugin-' . $slug . '@*.json') as $old) {
            wp_delete_file((string) $old);
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Draco's own cache file, as the core checksums
        @file_put_contents($file, $content);
    }

    private static function cacheFile(string $slug, string $version): string
    {
        $up = wp_upload_dir(null, false);

        return wp_normalize_path(trailingslashit((string) $up['basedir']) . 'draco-insomnis/plugin-' . $slug . '@' . sanitize_file_name($version) . '.json');
    }
}
