<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

/**
 * Draco's section of the .htaccess in the media folder (uploads), without WordPress: no PHP file there
 * runs when someone asks for it from the web.
 *
 * Media folders hold images and documents. The PHP files found in them on ten sites (5-dic-2026) were
 * empty index.php files and template caches that plugins load with include, never by URL; what a file
 * upload flaw writes there is opened by URL. The section denies the request, whatever the file is: it
 * needs no list of vulnerable plugins. Apache and LiteSpeed read it; nginx does not, which is why it
 * is checked with a real request (UploadsGuard).
 */
final class UploadsRules
{
    public const BEGIN = '# BEGIN Draco Uploads';
    public const END = '# END Draco Uploads';

    /** php, php5, php7, php8, phtml, phar, pht, phps, in any case, also before another extension (shell.php.jpg). */
    public const PATTERN = '\.([Pp][Hh][Pp][0-9]?|[Pp][Hh][Tt][Mm][Ll]|[Pp][Hh][Aa][Rr]|[Pp][Hh][Tt]|[Pp][Hh][Pp][Ss])(\.|$)';

    /** The same names as a PHP regular expression on a file name, for what Vigía reads in uploads. */
    public const PHP_NAME = '/\.(php\d?|phtml|phar|pht|phps)(\.|$)/i';

    public static function section(): string
    {
        return implode("\n", [
            self::BEGIN,
            '# PHP files in the media folder never run from the web. Draco Insomnis writes this section: switch it off in Integrity.',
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

    /** True when the .htaccess holds Draco's section. */
    public static function has(string $htaccess): bool
    {
        return preg_match('/^' . preg_quote(self::BEGIN, '/') . '\R.*?^' . preg_quote(self::END, '/') . '$/ms', $htaccess) === 1;
    }

    /** The .htaccess without Draco's section, and nothing else changed. */
    public static function strip(string $htaccess): string
    {
        $out = (string) preg_replace('/^' . preg_quote(self::BEGIN, '/') . '\R.*?^' . preg_quote(self::END, '/') . '\R?(?:\R(?=\S))?/ms', '', $htaccess);

        return ltrim($out, "\r\n") === '' ? '' : ltrim($out, "\r\n");
    }

    /** The .htaccess with Draco's section at the top, before what plugins wrote there (Smush, caches). */
    public static function apply(string $htaccess): string
    {
        $rest = self::strip($htaccess);

        return self::section() . ($rest !== '' ? "\n" . $rest : '');
    }

    /** True for a file name the section denies. */
    public static function denies(string $name): bool
    {
        return preg_match('/' . self::PATTERN . '/', $name) === 1;
    }
}
