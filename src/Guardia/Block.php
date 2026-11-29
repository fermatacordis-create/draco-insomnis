<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

defined('ABSPATH') || exit;

/**
 * Blocks access to a file Guardia found, without touching the file (docs/adr/0002).
 *
 * The block is a line in Guardia's section of the .htaccess next to WordPress (BlockRules). The section
 * is always rebuilt from Guardia's table, so it holds exactly what is blocked there. Every write keeps a
 * copy of the previous .htaccess (in the quarantine folder, outside the web root when possible), and
 * is undone at once if the site's home page stops answering.
 *
 * Whether the server obeys is checked with a real request, but never to the suspicious file, which
 * would run it if the block did not work: a harmless probe file is created next to it, blocked by the
 * same section, and asked for. 403 means the section works in that folder; anything else means this
 * server does not read it (nginx, or a folder with rewrite rules of its own), and the block is undone.
 */
final class Block
{
    public const OK = 'ok';
    public const NOT_ALLOWED = 'not_allowed';
    public const BUSY = 'busy';
    public const MISSING = 'missing';
    public const UNSUPPORTED = 'unsupported';
    public const NO_HTACCESS = 'no_htaccess';
    public const NOT_EFFECTIVE = 'not_effective';
    public const SITE_DOWN = 'site_down';

    private const KEEP_BACKUPS = 5;
    /** Requests to the probe, one second apart, before deciding the server does not obey. */
    private const CHECKS = 6;

    public static function htaccess(): string
    {
        return wp_normalize_path(ABSPATH) . '.htaccess';
    }

    /** The path of an item's file relative to the .htaccess folder, or '' when it is not under it. */
    public static function relative(string $kind, string $key): string
    {
        $src = Quarantine::source($kind, $key);
        $root = realpath(ABSPATH);
        if ($src === '' || $root === false) {
            return '';
        }
        $root = rtrim(wp_normalize_path($root), '/');

        return QuarantineEntry::inside($root, $src) ? substr($src, strlen($root) + 1) : '';
    }

    /** Blocks an item's file. */
    public static function add(int $itemId, int $userId): string
    {
        return self::change($itemId, $userId, Remediation::BLOCK);
    }

    /** Lifts the block of an item. */
    public static function remove(int $itemId, int $userId): string
    {
        return self::change($itemId, $userId, Remediation::UNBLOCK);
    }

    /**
     * Rewrites the section from what Guardia's table says is blocked: after a quarantine or a restore
     * the file is no longer there, or no longer blocked. Writes nothing when it is already right.
     */
    public static function sync(): void
    {
        $file = self::htaccess();
        $now = is_file($file) ? (string) file_get_contents($file) : '';
        $want = BlockRules::apply($now, BlockRules::section(self::blockedPaths()));
        if ($want !== $now) {
            self::write($want, $now);
        }
    }

    /** What the section holds now, from Guardia's table (docs/adr/0005 adds folders and «no folder lists»). @return list<string> */
    public static function pathsNow(): array
    {
        return self::blockedPaths();
    }

    /**
     * Writes the section with $paths and, when $works is given, asks it until it answers true (up to a
     * few seconds: LiteSpeed reads a changed .htaccess late). If it never does, the previous .htaccess
     * comes back and NOT_EFFECTIVE is returned (docs/adr/0005: an exposure fix is checked by asking again).
     *
     * @param list<string> $paths
     * @param (callable(): bool)|null $works
     */
    public static function applyChecked(array $paths, ?callable $works): string
    {
        $file = self::htaccess();
        if ((is_file($file) && !wp_is_writable($file)) || (!is_file($file) && !wp_is_writable(dirname($file)))) {
            return self::NO_HTACCESS;
        }
        $existed = is_file($file);
        $before = $existed ? (string) file_get_contents($file) : '';
        if (!self::write(BlockRules::apply($before, BlockRules::section($paths)), $before)) {
            return self::SITE_DOWN;
        }
        if ($works === null) {
            return self::OK;
        }
        for ($i = 0; $i < self::CHECKS; $i++) {
            if ($i > 0) {
                sleep(1);
            }
            if ($works()) {
                return self::OK;
            }
        }
        self::undo($before, $existed);

        return self::NOT_EFFECTIVE;
    }

    private static function change(int $itemId, int $userId, string $action): string
    {
        $item = Store::item($itemId);
        if ($item === null || !in_array($action, Remediation::allowed((string) $item['kind'], (string) $item['fingerprint'], (string) $item['state'], (string) $item['remediation']), true)) {
            return self::NOT_ALLOWED;
        }
        if (!Lock::take($itemId)) {
            return self::BUSY;
        }
        try {
            $file = self::htaccess();
            if ((is_file($file) && !wp_is_writable($file)) || (!is_file($file) && !wp_is_writable(dirname($file)))) {
                return self::NO_HTACCESS;
            }
            $existed = is_file($file);
            $before = $existed ? (string) file_get_contents($file) : '';
            $paths = self::blockedPaths();
            $rel = '';
            if ($action === Remediation::BLOCK) {
                if (Quarantine::source((string) $item['kind'], (string) $item['item_key']) === '') {
                    return self::MISSING;
                }
                $rel = self::relative((string) $item['kind'], (string) $item['item_key']);
                if ($rel === '' || BlockRules::rule($rel) === null) {
                    return self::UNSUPPORTED;
                }
                $paths[] = $rel;
            } else {
                $rel = (string) ($item['block_path'] ?? '');
                $paths = array_values(array_diff($paths, [$rel]));
            }
            if ($action === Remediation::BLOCK) {
                $probe = self::probe($rel);
                if ($probe === null) {
                    return self::UNSUPPORTED;
                }
                if (!self::write(BlockRules::apply($before, BlockRules::section(array_merge($paths, [$probe['rel']]))), $before)) {
                    self::dropProbe($probe);

                    return self::SITE_DOWN;
                }
                $code = self::check($probe['url']);
                self::dropProbe($probe);
                if ($code !== 403) {
                    self::undo($before, $existed);

                    return self::NOT_EFFECTIVE;
                }
            }
            // The section without the probe: only what is blocked.
            if (!self::write(BlockRules::apply($before, BlockRules::section($paths)), $before)) {
                return self::SITE_DOWN;
            }
            if (!Store::remediate($itemId, $action, $userId, 'ok', ['path' => $rel], $action === Remediation::BLOCK ? $rel : '')) {
                self::undo($before, $existed);

                return self::BUSY;
            }

            return self::OK;
        } finally {
            Lock::release($itemId);
        }
    }

    /**
     * Asks for the probe until it answers 403, for a few seconds: LiteSpeed notices a changed .htaccess
     * about a second later (and later still if it changed twice in the same second).
     */
    private static function check(string $url): int
    {
        $code = 0;
        for ($i = 0; $i < self::CHECKS; $i++) {
            if ($i > 0) {
                sleep(1);
            }
            $code = (int) wp_remote_retrieve_response_code(wp_remote_get(add_query_arg('draco', (string) wp_rand(), $url), ['timeout' => 10, 'redirection' => 0, 'sslverify' => false]));
            if ($code === 403) {
                break;
            }
        }

        return $code;
    }

    /**
     * LiteSpeed notices a changed .htaccess by its modification time, in whole seconds: two writes in
     * the same second look like one, and the second one would not be read. The new file gets a later time.
     */
    private static function newMtime(string $file, int $before): void
    {
        clearstatcache(true, $file);
        if ($before > 0 && (int) filemtime($file) <= $before) {
            sleep(1);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_touch -- only the time changes
            @touch($file, max(time(), $before + 1));
            clearstatcache(true, $file);
        }
    }

    /** Puts the .htaccess back as it was before this change (or removes it, if there was none). */
    private static function undo(string $before, bool $existed): void
    {
        if ($existed) {
            $file = self::htaccess();
            $mtime = (int) filemtime($file);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- see write()
            @file_put_contents($file, $before, LOCK_EX);
            self::newMtime($file, $mtime);
        } else {
            wp_delete_file(self::htaccess());
        }
    }

    /** @return list<string> */
    private static function blockedPaths(): array
    {
        return array_values(array_filter(array_map('strval', Store::blockedPaths())));
    }

    /**
     * A harmless file next to $rel, for the check request.
     *
     * @return array{file: string, rel: string, url: string}|null
     */
    private static function probe(string $rel): ?array
    {
        $name = 'draco-probe-' . wp_generate_password(12, false, false) . '.txt';
        $dirRel = dirname($rel) === '.' ? '' : dirname($rel) . '/';
        $file = wp_normalize_path(ABSPATH) . $dirRel . $name;
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents, PluginCheck.CodeAnalysis.WriteFile.ABSPATHDetected -- a probe next to the blocked file, removed at once: it must be in that folder to test the block there
        if (@file_put_contents($file, "Draco Insomnis: block check. This file is removed at once.\n") === false) {
            return null;
        }

        return ['file' => $file, 'rel' => $dirRel . $name, 'url' => site_url('/' . $dirRel . $name)];
    }

    /** @param array{file: string} $probe */
    private static function dropProbe(array $probe): void
    {
        wp_delete_file($probe['file']);
    }

    /**
     * Writes the .htaccess after keeping a copy of $previous, then asks for the home page: if it no
     * longer answers (a server that rejects the section), the copy goes back at once.
     */
    private static function write(string $content, string $previous): bool
    {
        $file = self::htaccess();
        if ($previous !== '') {
            self::backup($previous);
        }
        $old = is_file($file) ? (string) file_get_contents($file) : null;
        $mtime = is_file($file) ? (int) filemtime($file) : 0;
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- WP_Filesystem may ask for FTP credentials
        if (@file_put_contents($file, $content, LOCK_EX) === false) {
            return false;
        }
        self::newMtime($file, $mtime);
        $home = (int) wp_remote_retrieve_response_code(wp_remote_get(home_url('/'), ['timeout' => 15, 'redirection' => 3, 'sslverify' => false]));
        if ($home >= 500 || $home === 0) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- see above
            $mtime = (int) filemtime($file);
            @file_put_contents($file, (string) $old, LOCK_EX);
            self::newMtime($file, $mtime);

            return false;
        }

        return true;
    }

    /** Keeps the last few .htaccess copies in the quarantine folder. */
    private static function backup(string $content): void
    {
        $dir = Quarantine::dir();
        if ($dir === '') {
            return;
        }
        $name = $dir . '/htaccess-' . gmdate('Ymd-His') . '-' . substr(md5($content), 0, 8) . '.bak';
        // phpcs:disable WordPress.WP.AlternativeFunctions -- see Quarantine::prepare()
        @file_put_contents($name, $content);
        @chmod($name, 0600);
        $all = (array) glob($dir . '/htaccess-*.bak');
        sort($all);
        foreach (array_slice($all, 0, max(0, count($all) - self::KEEP_BACKUPS)) as $old) {
            @unlink((string) $old);
        }
        // phpcs:enable
    }
}
