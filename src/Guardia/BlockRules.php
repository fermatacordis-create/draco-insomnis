<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

/**
 * Guardia's section of .htaccess (docs/adr/0002), without WordPress.
 *
 * Draco's PHP never sees a direct request to a PHP file: the web server runs it without loading
 * WordPress. So a block is a line the web server reads, one exact path per line, inside a section of
 * its own at the top of the .htaccess next to wp-config (Apache and LiteSpeed read it; nginx does not,
 * which is why every block is checked with a real request).
 */
final class BlockRules
{
    public const BEGIN = '# BEGIN Draco Guardia';
    public const END = '# END Draco Guardia';

    /**
     * The rule for one path relative to the .htaccess folder, or null for a path Draco does not write
     * (anything beyond letters, digits and . _ - / @ ~ +, or a part that climbs out).
     */
    public static function rule(string $rel): ?string
    {
        if (!QuarantineEntry::safeKey($rel) || preg_match('#^[A-Za-z0-9._/@~+-]+$#', $rel) !== 1) {
            return null;
        }

        return 'RewriteRule ^' . preg_replace('/([.+])/','\\\\$1', $rel) . '$ - [F,L]';
    }

    /**
     * The whole section for these paths; '' when there is nothing to block.
     *
     * @param list<string> $paths
     */
    public static function section(array $paths): string
    {
        $rules = [];
        foreach ($paths as $p) {
            $r = self::rule($p);
            if ($r !== null) {
                $rules[$r] = true;
            }
        }
        if ($rules === []) {
            return '';
        }

        return implode("\n", array_merge([
            self::BEGIN,
            '# Files Guardia found and an administrator blocked. Draco Insomnis rewrites this section: edit it from Integrity.',
            '<IfModule mod_rewrite.c>',
            'RewriteEngine On',
        ], array_keys($rules), ['</IfModule>', self::END])) . "\n";
    }

    /** The .htaccess without Guardia's section. */
    public static function strip(string $htaccess): string
    {
        $out = preg_replace('/^' . preg_quote(self::BEGIN, '/') . '\R.*?^' . preg_quote(self::END, '/') . '\R?(?:\R(?=\S))?/ms', '', $htaccess);

        return ltrim((string) $out, "\r\n") === '' ? '' : (string) $out;
    }

    /** The .htaccess with $section at the top, before WordPress's own rules, and nothing else changed. */
    public static function apply(string $htaccess, string $section): string
    {
        $rest = self::strip($htaccess);
        if ($section === '') {
            return $rest;
        }

        return $section . ($rest !== '' ? "\n" . ltrim($rest, "\r\n") : '');
    }

    /** The paths blocked in a section, for the check after writing it. @return list<string> */
    public static function paths(string $htaccess): array
    {
        if (preg_match('/^' . preg_quote(self::BEGIN, '/') . '\R(.*?)^' . preg_quote(self::END, '/') . '/ms', $htaccess, $m) !== 1) {
            return [];
        }
        preg_match_all('/^RewriteRule \^(.+)\$ - \[F,L\]$/m', $m[1], $r);

        return array_map(static fn (string $p): string => stripslashes($p), $r[1]);
    }
}
