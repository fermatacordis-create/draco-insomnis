<?php
declare(strict_types=1);

namespace DracoInsomnis\Core;

/**
 * PHP files in a CMS's media folders never run from the web: a section in each folder's .htaccess, then
 * a check with real requests, undone by itself when the server does not obey (nginx) or the site or its
 * pictures stop answering. The same idea as WordPress's Guardia\UploadsGuard, without WordPress: the CMS
 * gives the folders, their URLs, a picture that loads, and a folder for copies.
 *
 * Media folders hold images and documents; what a file upload flaw writes there is opened by URL, and the
 * section denies that request whatever the file is. A PHP file a module loads with include still works.
 */
final class UploadsLock
{
    public const BEGIN = '# BEGIN Draco Uploads';
    public const END = '# END Draco Uploads';

    /** php, php5, php7, php8, phtml, phar, pht, phps, in any case, also before another extension (shell.php.jpg). */
    public const PATTERN = '\.([Pp][Hh][Pp][0-9]?|[Pp][Hh][Tt][Mm][Ll]|[Pp][Hh][Aa][Rr]|[Pp][Hh][Tt]|[Pp][Hh][Pp][Ss])(\.|$)';

    public const OK = 'ok';
    public const OFF = 'off';
    public const NO_WRITE = 'no_write';
    public const NOT_EFFECTIVE = 'not_effective';
    public const SITE_DOWN = 'site_down';
    public const MEDIA_DOWN = 'media_down';
    /** Only checked, not written (the CMS protects the folder itself, e.g. Drupal's files folder). */
    public const ALREADY = 'already';

    /** Rounds of probes at most, and how many in a row must all answer 403 (LiteSpeed workers reload apart). */
    private const CHECKS = 20;
    private const STEADY = 3;
    private const KEEP_BACKUPS = 5;

    public static function section(): string
    {
        return implode("\n", [
            self::BEGIN,
            '# PHP files in the media folder never run from the web. Draco Insomnis writes this section: switch it off in its settings.',
            '<FilesMatch "' . self::PATTERN . '">',
            '<IfModule mod_authz_core.c>',
            'Require all denied',
            '</IfModule>',
            '<IfModule !mod_authz_core.c>',
            'Order allow,deny',
            'Deny from all',
            '</IfModule>',
            '</FilesMatch>',
            self::END,
        ]) . "\n";
    }

    public static function has(string $htaccess): bool
    {
        return preg_match('/^' . preg_quote(self::BEGIN, '/') . '\R.*?^' . preg_quote(self::END, '/') . '$/ms', $htaccess) === 1;
    }

    public static function strip(string $htaccess): string
    {
        $out = (string) preg_replace('/\R?^' . preg_quote(self::BEGIN, '/') . '\R.*?^' . preg_quote(self::END, '/') . '(?:\R|$)/ms', '', $htaccess);

        return ltrim($out, "\r\n");
    }

    /**
     * Draco's section at the end, after what the CMS or a module wrote there: Apache applies <Files>
     * sections in order and the last one wins, so a CMS rule that lets pictures through (PrestaShop's
     * img/) cannot let name.php.jpg through again.
     */
    public static function apply(string $htaccess): string
    {
        $rest = rtrim(self::strip($htaccess));

        return ($rest !== '' ? $rest . "\n\n" : '') . self::section();
    }

    public static function denies(string $name): bool
    {
        return preg_match('/' . self::PATTERN . '/', $name) === 1;
    }

    /**
     * Writes the section in every folder, then checks it; on any failure every folder is put back.
     *
     * @param array<string, string>  $dirs    absolute folder => its URL
     * @param callable(string): int  $code    HTTP status of a URL, following no redirect (0: no answer)
     * @param string                 $home    the site's home page
     * @param string                 $picture a picture that loads now, to check it still does ('' none)
     * @param string                 $backups a folder for copies of the replaced files ('' none)
     */
    public static function lock(array $dirs, callable $code, string $home, string $picture, string $backups, ?callable $wait = null): string
    {
        $before = [];
        foreach ($dirs as $dir => $url) {
            $file = rtrim($dir, '/') . '/.htaccess';
            if (!is_dir($dir) || (is_file($file) ? !is_writable($file) : !is_writable($dir))) {
                return self::NO_WRITE;
            }
            $before[$file] = is_file($file) ? (string) file_get_contents($file) : null;
        }
        $pictureBefore = $picture !== '' ? $code($picture) : 0;
        foreach ($before as $file => $old) {
            $want = self::apply((string) $old);
            if ($want === (string) $old) {
                continue;
            }
            if ($old !== null && $old !== '') {
                self::backup($backups, $old);
            }
            if (!self::write($file, $want)) {
                self::restoreAll($before);

                return self::NO_WRITE;
            }
        }
        $state = self::check($dirs, $code, $wait);
        if ($state === self::OK) {
            $home = $code($home);
            if ($home === 0 || $home >= 500) {
                $state = self::SITE_DOWN;
            } elseif ($pictureBefore === 200 && $code($picture) !== 200) {
                $state = self::MEDIA_DOWN;
            }
        }
        if ($state !== self::OK) {
            self::restoreAll($before);
        }

        return $state;
    }

    /** @param array<string, string> $dirs */
    public static function unlock(array $dirs, string $backups): string
    {
        foreach (array_keys($dirs) as $dir) {
            $file = rtrim($dir, '/') . '/.htaccess';
            if (!is_file($file)) {
                continue;
            }
            $old = (string) file_get_contents($file);
            if (!self::has($old)) {
                continue;
            }
            if (!is_writable($file)) {
                return self::NO_WRITE;
            }
            self::backup($backups, $old);
            $rest = self::strip($old);
            if ($rest === '') {
                @unlink($file);
            } else {
                self::write($file, $rest);
            }
        }

        return self::OFF;
    }

    /**
     * Only asks: does a PHP file in these folders answer anything but 403? For folders the CMS protects
     * itself. ALREADY when every probe is refused, NOT_EFFECTIVE when one runs or is served.
     *
     * @param array<string, string> $dirs
     */
    public static function verify(array $dirs, callable $code, ?callable $wait = null): string
    {
        // Only name.php: a CMS's own rule may serve name.php.jpg as the picture it claims to be, which
        // runs nothing, and a status code cannot tell that apart from running it.
        $state = self::check($dirs, $code, $wait, 1, ['.php']);

        return $state === self::OK ? self::ALREADY : $state;
    }

    /**
     * Harmless probes in every folder (name.php and name.php.jpg, plain text, no PHP tag): all must
     * answer 403, $steady rounds in a row.
     *
     * @param array<string, string> $dirs
     * @param list<string>          $exts
     */
    private static function check(array $dirs, callable $code, ?callable $wait, int $steadyNeeded = self::STEADY, array $exts = ['.php', '.php.jpg']): string
    {
        $name = 'draco-probe-' . bin2hex(random_bytes(6));
        $probes = [];
        foreach ($dirs as $dir => $url) {
            foreach ($exts as $ext) {
                $file = rtrim($dir, '/') . '/' . $name . $ext;
                if (@file_put_contents($file, "Draco Insomnis: uploads check. This file is removed at once.\n") === false) {
                    self::remove(array_keys($probes));

                    return self::NO_WRITE;
                }
                $probes[$file] = rtrim($url, '/') . '/' . $name . $ext;
            }
        }
        $wait ??= static function (): void {
            sleep(1);
        };
        $steady = 0;
        for ($i = 0; $i < self::CHECKS && $steady < $steadyNeeded; $i++) {
            if ($i > 0) {
                $wait();
            }
            $all = true;
            foreach ($probes as $url) {
                if ($code($url . '?draco=' . bin2hex(random_bytes(4))) !== 403) {
                    $all = false;
                    break;
                }
            }
            $steady = $all ? $steady + 1 : 0;
            if (!$all && $steadyNeeded === 1) {
                break;
            }
        }
        self::remove(array_keys($probes));

        return $steady >= $steadyNeeded ? self::OK : self::NOT_EFFECTIVE;
    }

    /** HTTP status of a URL with curl or streams, no redirect followed; 0 when nothing answered. */
    public static function status(string $url): int
    {
        if (function_exists('curl_init')) {
            $ch = curl_init($url);
            curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_NOBODY => false, CURLOPT_TIMEOUT => 15, CURLOPT_FOLLOWLOCATION => false,
                CURLOPT_SSL_VERIFYPEER => false, CURLOPT_SSL_VERIFYHOST => 0, CURLOPT_USERAGENT => 'Draco-Insomnis uploads check']);
            curl_exec($ch);
            $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
            if (PHP_VERSION_ID < 80000) {
                curl_close($ch);
            }

            return $status;
        }
        $ctx = stream_context_create(['http' => ['timeout' => 15, 'ignore_errors' => true, 'follow_location' => 0, 'user_agent' => 'Draco-Insomnis uploads check'],
            'ssl' => ['verify_peer' => false, 'verify_peer_name' => false]]);
        @file_get_contents($url, false, $ctx);
        $lines = function_exists('http_get_last_response_headers') ? (array) http_get_last_response_headers() : (array) ($http_response_header ?? []);

        return preg_match('#^HTTP/\S+\s+(\d{3})#', (string) ($lines[0] ?? ''), $m) === 1 ? (int) $m[1] : 0;
    }

    /** @param array<string, string|null> $before file => content, null when there was none */
    private static function restoreAll(array $before): void
    {
        foreach ($before as $file => $old) {
            if ($old === null) {
                @unlink($file);
            } else {
                self::write($file, $old);
            }
        }
    }

    /** @param list<string> $files */
    private static function remove(array $files): void
    {
        foreach ($files as $f) {
            @unlink($f);
        }
    }

    private static function write(string $file, string $content): bool
    {
        clearstatcache(true, $file);
        $mtime = is_file($file) ? (int) filemtime($file) : 0;
        if (@file_put_contents($file, $content, LOCK_EX) === false) {
            return false;
        }
        // LiteSpeed notices a changed .htaccess by its modification time, in whole seconds.
        clearstatcache(true, $file);
        if ($mtime > 0 && (int) filemtime($file) <= $mtime) {
            @touch($file, max(time(), $mtime + 1));
        }

        return true;
    }

    private static function backup(string $dir, string $content): void
    {
        if ($dir === '' || (!is_dir($dir) && !@mkdir($dir, 0700, true))) {
            return;
        }
        $name = rtrim($dir, '/') . '/uploads-htaccess-' . gmdate('Ymd-His') . '-' . substr(md5($content), 0, 8) . '.bak';
        @file_put_contents($name, $content);
        @chmod($name, 0600);
        $all = glob(rtrim($dir, '/') . '/uploads-htaccess-*.bak') ?: [];
        sort($all);
        self::remove(array_slice($all, 0, max(0, count($all) - self::KEEP_BACKUPS)));
    }
}
