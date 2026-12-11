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
    /** Not a path: «no folder lists» (docs/adr/0005, EXP-004), written as «Options -Indexes». */
    public const NO_INDEXES = '@noindexes';
    /**
     * Not a path: «no readme or changelog of a plugin or theme» (docs/adr/0005). They say which plugins
     * run and their versions; one line covers all of them, wherever wp-content is, also inside a
     * plugin's own folders.
     */
    public const NO_READMES = '@noreadmes';
    /** The rule NO_READMES writes. */
    public const READMES_RULE = 'RewriteRule (^|/)(plugins|themes)/.+/(readme|changelog)\.(txt|md)$ - [F,L,NC]';
    /** The same paths, for PHP (relative to the .htaccess folder). */
    public const READMES_PATTERN = '#(^|/)(plugins|themes)/.+/(readme|changelog)\.(txt|md)$#i';

    /**
     * The rule for one path relative to the .htaccess folder, or null for a path Draco does not write
     * (anything beyond letters, digits and . _ - / @ ~ +, or a part that climbs out).
     */
    public static function rule(string $rel): ?string
    {
        // A folder («.git/», docs/adr/0005): the folder and everything in it.
        $folder = str_ends_with($rel, '/');
        $path = $folder ? substr($rel, 0, -1) : $rel;
        if (!QuarantineEntry::safeKey($path) || preg_match('#^[A-Za-z0-9._/@~+-]+$#', $path) !== 1 || str_starts_with($path, '@')) {
            return null;
        }
        $re = preg_replace('/([.+])/', '\\\\$1', $path);

        return $folder ? 'RewriteRule ^' . $re . '(/|$) - [F,L]' : 'RewriteRule ^' . $re . '$ - [F,L]';
    }

    /**
     * The whole section for these paths; '' when there is nothing to block.
     *
     * @param list<string> $paths
     */
    public static function section(array $paths): string
    {
        $rules = [];
        $noIndexes = false;
        foreach ($paths as $p) {
            if ($p === self::NO_INDEXES) {
                $noIndexes = true;
                continue;
            }
            if ($p === self::NO_READMES) {
                $rules[self::READMES_RULE] = true;
                continue;
            }
            $r = self::rule($p);
            if ($r !== null) {
                $rules[$r] = true;
            }
        }
        if ($rules === [] && !$noIndexes) {
            return '';
        }
        $lines = [self::BEGIN, '# Files Guardia found and an administrator blocked. Draco Insomnis rewrites this section: edit it from Integrity.'];
        if ($noIndexes) {
            $lines[] = 'Options -Indexes';
        }
        if ($rules !== []) {
            $lines = array_merge($lines, ['<IfModule mod_rewrite.c>', 'RewriteEngine On'], array_keys($rules), ['</IfModule>']);
        }
        $lines[] = self::END;

        return implode("\n", $lines) . "\n";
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
        preg_match_all('/^RewriteRule \^(.+?)(\$|\(\/\|\$\)) - \[F,L\]$/m', $m[1], $r, PREG_SET_ORDER);
        $out = preg_match('/^Options -Indexes$/m', $m[1]) === 1 ? [self::NO_INDEXES] : [];
        if (preg_match('/^' . preg_quote(self::READMES_RULE, '/') . '$/m', $m[1]) === 1) {
            $out[] = self::NO_READMES;
        }
        foreach ($r as $x) {
            $out[] = stripslashes($x[1]) . ($x[2] === '$' ? '' : '/');
        }

        return $out;
    }
}
