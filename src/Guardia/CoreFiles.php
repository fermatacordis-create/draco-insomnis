<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

/**
 * WordPress core files against the official checksums from wordpress.org (docs/adr/0001).
 *
 * Two findings: a core file whose content differs from the release («modified»), and a PHP file inside
 * wp-admin, wp-includes or the site root that no release has («not part of WordPress»), the usual hiding
 * places of a backdoor. Missing core files are not reported (hardening guides delete some). wp-content is
 * left out: bundled themes and plugins are updated on their own.
 */
final class CoreFiles
{
    private const API = 'https://api.wordpress.org/core/checksums/1.0/';
    /** Root files that are the site's own, not WordPress's. */
    private const OWN_ROOT = ['wp-config.php'];

    private static string $error = '';
    /** @var array<string, string>|null the checksums read in this request */
    private static ?array $sums = null;

    /**
     * Pure comparison.
     *
     * @param array<string, string> $sums   path => md5 of the release
     * @param array<string, string> $actual path => md5 of the file on disk (only paths of $sums that exist)
     * @param list<string>          $php    PHP files found in wp-admin, wp-includes and the root
     * @param array<string, string> $heads  path => the first bytes of each of those files (to tell harmless ones)
     * @return array<string, array{fp: string, danger: bool}> «core|path» => «modified:md5» or «extra»
     */
    public static function deviations(array $sums, array $actual, array $php, array $heads = []): array
    {
        $items = [];
        foreach ($sums as $path => $md5) {
            if (str_starts_with($path, 'wp-content/') || !isset($actual[$path]) || hash_equals(strtolower($md5), strtolower($actual[$path]))) {
                continue;
            }
            $id = Diff::CORE . '|' . $path;
            $items[$id] = ['fp' => 'modified:' . $actual[$path], 'danger' => true];
        }
        foreach ($php as $path) {
            if (isset($sums[$path]) || in_array($path, self::OWN_ROOT, true) || !self::watched($path)) {
                continue;
            }
            $id = Diff::CORE . '|' . $path;
            $items[$id] = ['fp' => 'extra', 'danger' => !self::harmless(basename($path), $heads[$path] ?? null)];
        }

        return $items;
    }

    /**
     * A PHP file that is not part of WordPress but cannot do anything: static HTML (the hosting's
     * default page), an emptied stub (comments, exit, a 404) or Wordfence's firewall loader. Still listed,
     * as a note; anything with real code stays high. Unknown content (unreadable) counts as code.
     */
    public static function harmless(string $name, ?string $head): bool
    {
        if ($head === null) {
            return false;
        }
        if (!str_contains($head, '<?')) {
            return true; // no PHP at all: static HTML
        }
        if ($name === 'wordfence-waf.php' && strlen($head) < 1024 && str_contains($head, '/wp-content/plugins/wordfence/waf/bootstrap.php') && !Diff::dangerous($head)) {
            return true;
        }
        $code = (string) preg_replace(['#/\*.*?\*/#s', '#(//|\#)[^\n]*#'], '', $head);
        $code = (string) preg_replace('/\s+/', '', $code);

        return preg_match('/^(<\?php|<\?)?((http_response_code\(\d*\)|exit(\(\d*\))?|die(\(\d*\))?|return);?)*(\?>)?$/i', $code) === 1;
    }

    /**
     * Where wordpress.org keeps the official copy of one core file of one release, or '' for anything
     * that is not a plain release number and a plain path (docs/adr/0002: «replace with the official copy»).
     */
    public static function officialUrl(string $version, string $path): string
    {
        if (preg_match('/^\d+\.\d+(\.\d+)?$/', $version) !== 1 || !QuarantineEntry::safeKey($path) || preg_match('#^[A-Za-z0-9._/-]+$#', $path) !== 1) {
            return '';
        }

        return 'https://core.svn.wordpress.org/tags/' . $version . '/' . $path;
    }

    /** wp-admin/…, wp-includes/… or a file in the root. */
    public static function watched(string $path): bool
    {
        return str_starts_with($path, 'wp-admin/') || str_starts_with($path, 'wp-includes/') || !str_contains($path, '/');
    }

    /** Why the last check could not run, or ''. */
    public static function error(): string
    {
        return self::$error;
    }

    /** @return list<string> PHP files in wp-admin, wp-includes and the root, relative to ABSPATH */
    public static function phpFiles(string $root): array
    {
        $out = [];
        foreach ((array) glob($root . '*.php') as $f) {
            $out[] = basename((string) $f);
        }
        foreach (['wp-admin', 'wp-includes'] as $dir) {
            if (!is_dir($root . $dir)) {
                continue;
            }
            try {
                $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($root . $dir, \FilesystemIterator::SKIP_DOTS));
                foreach ($it as $f) {
                    if ($f->isFile() && preg_match('/\.(php\d?|phtml|phar)$/i', $f->getFilename()) === 1) {
                        $out[] = ltrim(substr(wp_normalize_path($f->getPathname()), strlen($root)), '/');
                    }
                }
            } catch (\Throwable) {
                // An unreadable folder: what was read so far is kept.
            }
        }

        return $out;
    }

    /** @return array<string, string>|null path => md5 for this version and language, from wordpress.org (kept on disk) */
    public static function sums(): ?array
    {
        if (self::$sums !== null) {
            return self::$sums;
        }
        self::$error = '';
        global $wp_version, $wp_local_package;
        $version = (string) $wp_version;
        $locale = isset($wp_local_package) && is_string($wp_local_package) && $wp_local_package !== '' ? $wp_local_package : 'en_US';
        if (preg_match('/^\d+\.\d+(\.\d+)?$/', $version) !== 1) {
            /* translators: %s: WordPress version */
            self::$error = sprintf(__('WordPress %s is not a release: there are no official checksums for it.', 'draco-insomnis'), $version);

            return null;
        }
        $file = self::cacheFile($version, $locale);
        if (is_readable($file)) {
            $cached = json_decode((string) file_get_contents($file), true);
            if (is_array($cached) && $cached !== []) {
                return self::$sums = $cached;
            }
        }
        $sums = self::download($version, $locale);
        if ($sums === null && $locale !== 'en_US') {
            $sums = self::download($version, 'en_US');
        }
        if ($sums === null) {
            return null;
        }
        if (wp_mkdir_p(dirname($file))) {
            file_put_contents($file, (string) wp_json_encode($sums));
        }

        return self::$sums = $sums;
    }

    /** @return array<string, string>|null */
    private static function download(string $version, string $locale): ?array
    {
        $res = wp_safe_remote_get(add_query_arg(['version' => $version, 'locale' => $locale], self::API), ['timeout' => 20, 'user-agent' => 'Draco-Insomnis']);
        if (is_wp_error($res)) {
            self::$error = $res->get_error_message();

            return null;
        }
        $code = (int) wp_remote_retrieve_response_code($res);
        $body = json_decode((string) wp_remote_retrieve_body($res), true);
        $sums = is_array($body) ? ($body['checksums'] ?? null) : null;
        // The API answers {"checksums": false} for a version or language it does not know.
        if ($code !== 200 || !is_array($sums) || $sums === []) {
            /* translators: %d: HTTP status code */
            self::$error = $code !== 200 ? sprintf(__('wordpress.org answered HTTP %d.', 'draco-insomnis'), $code) : __('wordpress.org has no checksums for this version.', 'draco-insomnis');

            return null;
        }
        $out = [];
        foreach ($sums as $path => $md5) {
            if (is_string($path) && is_string($md5) && preg_match('/^[a-f0-9]{32}$/i', $md5) === 1) {
                $out[$path] = strtolower($md5);
            }
        }

        return $out !== [] ? $out : null;
    }

    private static function cacheFile(string $version, string $locale): string
    {
        $up = wp_upload_dir(null, false);

        return wp_normalize_path(trailingslashit((string) $up['basedir']) . 'draco-insomnis/core-' . sanitize_file_name($version . '-' . $locale) . '.json');
    }
}
