<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

/**
 * What the site shows to the web (docs/adr/0005), without WordPress: whether an answer to one of
 * Guardia's own requests is a real exposure.
 *
 * Every rule looks at what came back, never at the status code alone: Draco's firewall, the host or a
 * CDN may answer 403, and many sites answer «not found» with 200. Only the content of a .env, a .git
 * folder, a backup, a folder list, a user list or a version string counts.
 */
final class Exposure
{
    /** Checks; each is also the start of the finding's fingerprint («env:…»). */
    public const ENV = 'env';
    public const GIT = 'git';
    public const BACKUP = 'backup';
    public const README = 'readme';
    public const LISTING = 'listing';
    public const USERS = 'users';
    public const VERSION = 'version';

    /** Bytes of each answer that are looked at. */
    public const HEAD_BYTES = 8192;
    /** Of the home page: block themes put a lot of CSS in <head> before the generator tag. */
    public const PAGE_BYTES = 65536;
    /** Files that look like copies, looked at per scan at most. */
    public const MAX_BACKUPS = 20;

    /** The check a fingerprint belongs to («env:ab12…» → «env»), or ''. */
    public static function checkOf(string $fp): string
    {
        $c = (string) strstr($fp, ':', true);

        return in_array($c, [self::ENV, self::GIT, self::BACKUP, self::README, self::LISTING, self::USERS, self::VERSION], true) ? $c : '';
    }

    /** A finding's fingerprint: the check and a short hash of what was seen (never the content itself). */
    public static function fingerprint(string $check, string $evidence): string
    {
        return $check . ':' . substr(hash('sha256', $evidence), 0, 16);
    }

    /** True for the checks that find something dangerous by itself (secrets, source, the whole site). */
    public static function dangerous(string $check): bool
    {
        return in_array($check, [self::ENV, self::GIT, self::BACKUP], true);
    }

    /** A .env file: at least two «NAME=value» lines, and not a web page. */
    public static function env(int $code, string $body): bool
    {
        if ($code !== 200 || self::html($body)) {
            return false;
        }

        return preg_match_all('/^\s*(export\s+)?[A-Z][A-Z0-9_]{1,63}\s*=/m', $body) >= 2;
    }

    /** /.git/HEAD («ref: refs/…» or a commit hash) or /.git/config («[core]»). */
    public static function git(int $code, string $body): bool
    {
        if ($code !== 200 || self::html($body)) {
            return false;
        }

        return preg_match('/^(ref:\s*refs\/\S+|[0-9a-f]{40})\s*$/', trim($body)) === 1 || preg_match('/^\s*\[core\]\s*$/m', $body) === 1;
    }

    /** A file name that looks like a copy someone left: database dumps, archives, editor and backup copies. */
    public static function backupName(string $name): bool
    {
        if (preg_match('/^wp-config\.php./i', $name) === 1) {
            return true;
        }

        return preg_match('/\.(sql|sql\.gz|sql\.zip|zip|tar|tar\.gz|tgz|gz|rar|7z|bak|old|orig|save|swp)$|~$/i', $name) === 1;
    }

    /**
     * A copy that holds the site's secrets: of wp-config.php (database password, keys) or a database
     * dump. Other copies (a plugin ZIP, a log archive) matter less (docs/adr/0006, after the run on the
     * owner's sites).
     */
    public static function secretCopy(string $name): bool
    {
        return preg_match('/^wp-config\.php./i', $name) === 1 || preg_match('/\.(sql|sql\.gz|sql\.zip)$/i', $name) === 1;
    }

    /** The answer for a copy is the copy itself: an archive header, SQL, or PHP source shown as text. */
    public static function backup(int $code, string $head): bool
    {
        if ($code !== 200 || $head === '') {
            return false;
        }
        if (str_starts_with($head, "PK\x03\x04") || str_starts_with($head, "\x1f\x8b") || str_starts_with($head, 'Rar!') || str_starts_with($head, "7z\xbc\xaf\x27\x1c")
            || (strlen($head) > 262 && substr($head, 257, 5) === 'ustar')) {
            return true;
        }
        if (self::html($head)) {
            return false;
        }

        return preg_match('/^-- (MySQL|MariaDB) dump|^-- phpMyAdmin SQL Dump|\bCREATE TABLE\b|\bINSERT INTO\b/mi', $head) === 1 || str_contains($head, '<?php');
    }

    /** A folder that lists its files. */
    public static function listing(int $code, string $body): bool
    {
        return $code === 200 && preg_match('/<title>\s*Index of \/|<h1>\s*Index of \//i', $body) === 1;
    }

    /** /?author=1 sends the visitor to the author's page, which carries the login name. */
    public static function authorRedirect(int $code, string $location): bool
    {
        return in_array($code, [301, 302, 303, 307, 308], true) && preg_match('#/author/[^/?\#]+#i', $location) === 1;
    }

    /** /wp-json/wp/v2/users answers a list of users with their slugs. */
    public static function restUsers(int $code, string $body): bool
    {
        if ($code !== 200) {
            return false;
        }
        $d = json_decode($body, true);

        return is_array($d) && isset($d[0]) && is_array($d[0]) && isset($d[0]['slug']);
    }

    /** The version a «generator» tag says, or '' (only one that carries a number). */
    public static function generator(string $html): string
    {
        if (preg_match('/<meta\b(?=[^>]*\bname\s*=\s*(["\']?)generator\1)[^>]*\bcontent\s*=\s*(["\'])([^"\']*?\d+\.\d+[^"\']*)\2/i', $html, $m) !== 1) {
            return '';
        }

        return trim($m[3]);
    }

    /** The PHP version an X-Powered-By header says, or ''. */
    public static function poweredBy(string $header): string
    {
        return preg_match('/PHP\/\d+\.\d+[\w.\-]*/i', $header, $m) === 1 ? $m[0] : '';
    }

    /**
     * WordPress's readme.html is served, or a plugin's or theme's readme.txt: its «=== Name ===» header
     * and «Stable tag:» or «Requires at least:» line say which plugin runs, and which version.
     */
    public static function readme(int $code, string $body): bool
    {
        if ($code !== 200) {
            return false;
        }
        if (preg_match('/<title>\s*WordPress\b/i', $body) === 1) {
            return true;
        }

        return !self::html($body) && preg_match('/^\s*===[^\n]+===\s*$/m', $body) === 1 && preg_match('/^\s*(Stable tag|Requires at least)\s*:/mi', $body) === 1;
    }

    /** True for the readme or changelog of a plugin or theme (the paths the «@noreadmes» rule covers). */
    public static function pluginReadme(string $rel): bool
    {
        return preg_match(BlockRules::READMES_PATTERN, $rel) === 1;
    }

    private static function html(string $body): bool
    {
        return preg_match('/^\s*(<!doctype\s+html|<html\b|<head\b|<body\b)/i', $body) === 1 || stripos($body, '</html>') !== false;
    }
}
