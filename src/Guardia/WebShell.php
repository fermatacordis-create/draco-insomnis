<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

/**
 * The only rule Guardia acts on by itself (docs/adr/0002, automatic block): a PHP file in uploads that
 * carries the name or a marker of a known web shell AND calls dangerous functions. Both at once, so a
 * file that merely mentions a shell's name, or a legitimate tool that uses eval, is never blocked
 * without an administrator.
 */
final class WebShell
{
    /** File names web shells are usually dropped with (the same family as the WAF's probe rule). */
    private const NAMES = '/^(wso|c99|r57|b374k|alfa[\w-]*|shell|webshell|indoxploit|minishell)\d*\.(php\d?|phtml|phar|pht)$/i';

    /** Strings that only the known web shells carry. */
    private const MARKERS = ['FilesMan', 'c99shell', 'r57shell', 'b374k', 'WSO_VERSION', 'AlfaTeam', 'ALFA_DATA', 'IndoXploit', 'Mini Shell'];

    public static function matches(string $fileName, string $head): bool
    {
        if (!Diff::dangerous($head)) {
            return false;
        }
        if (preg_match(self::NAMES, basename($fileName)) === 1) {
            return true;
        }
        foreach (self::MARKERS as $m) {
            if (str_contains($head, $m)) {
                return true;
            }
        }

        return false;
    }
}
