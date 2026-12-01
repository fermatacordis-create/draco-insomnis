<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

defined('ABSPATH') || exit;

/**
 * Guardia's quarantine (docs/adr/0002): moves a suspicious file where it cannot run, and puts it back.
 *
 * The folder is chosen once and remembered: outside the web root when the host lets Draco write there
 * (the folder above the site's document root), otherwise a folder with a random name inside uploads,
 * closed with its own .htaccess. Files keep a name no server runs as PHP and mode 0600. Nothing here is
 * ever deleted by itself; deleting a quarantined file is a later step of ADR 0002.
 */
final class Quarantine
{
    public const OPTION_DIR = 'draco_guardia_quarantine_dir';

    /** Results. */
    public const OK = 'ok';
    public const NOT_ALLOWED = 'not_allowed';
    public const BUSY = 'busy';
    public const MISSING = 'missing';
    public const UNSAFE = 'unsafe';
    public const NO_FOLDER = 'no_folder';
    public const MOVE_FAILED = 'move_failed';
    public const CHANGED = 'changed';
    public const TAKEN = 'taken';

    /** The folder the file of an item lives in, by kind; '' for kinds that are not files. */
    public static function root(string $kind): string
    {
        $root = '';
        if ($kind === Diff::UPLOAD_PHP) {
            $root = (string) (wp_upload_dir(null, false)['basedir'] ?? '');
        } elseif ($kind === Diff::CORE) {
            $root = ABSPATH;
        } elseif ($kind === Diff::MU_PLUGIN) {
            $root = defined('WPMU_PLUGIN_DIR') ? (string) WPMU_PLUGIN_DIR : WP_CONTENT_DIR . '/mu-plugins';
        } elseif ($kind === Diff::DROPIN) {
            $root = WP_CONTENT_DIR;
        } elseif ($kind === Diff::EXPOSURE) {
            $root = ABSPATH; // docs/adr/0005: a copy left in the WordPress folder or wp-content, by its path
        } elseif ($kind === Diff::PLUGIN_FILE) {
            $root = WP_PLUGIN_DIR; // docs/adr/0004: keys are «<plugin folder>/<path>»
        } elseif ($kind === Diff::THEME_FILE) {
            $root = (string) get_theme_root(); // docs/adr/0011: keys are «<theme folder>/<path>»
        }
        $real = $root !== '' ? realpath($root) : false;

        return $real !== false ? wp_normalize_path($real) : '';
    }

    /** The real path of an item's file, or '' when the key could lead anywhere else. */
    public static function source(string $kind, string $key): string
    {
        $root = self::root($kind);
        if ($root === '' || !QuarantineEntry::safeKey($key)) {
            return '';
        }
        $path = $root . '/' . $key;
        if (is_link($path)) {
            return '';
        }
        $real = realpath($path);
        if ($real === false) {
            return '';
        }
        $real = wp_normalize_path($real);

        return QuarantineEntry::inside($root, $real) && is_file($real) ? $real : '';
    }

    /** Where the file goes back to: the item's path, checked the same way, even if nothing is there now. */
    private static function target(string $kind, string $key): string
    {
        $root = self::root($kind);
        if ($root === '' || !QuarantineEntry::safeKey($key)) {
            return '';
        }
        $parent = realpath(dirname($root . '/' . $key));
        if ($parent === false) {
            return '';
        }
        $path = wp_normalize_path($parent) . '/' . basename($key);

        return QuarantineEntry::inside($root, $path) ? $path : '';
    }

    /** The quarantine folder, made on first use; '' when no place can be written. */
    public static function dir(bool $create = true): string
    {
        $known = (string) get_option(self::OPTION_DIR, '');
        if ($known !== '' && is_dir($known)) {
            return $known;
        }
        if (!$create) {
            return '';
        }
        foreach ([self::outsideCandidate(), self::uploadsCandidate()] as $c) {
            if ($c !== '' && self::prepare($c)) {
                update_option(self::OPTION_DIR, $c, false);

                return $c;
            }
        }

        return '';
    }

    /** True when the folder is outside what the web server publishes. */
    public static function outsideWebRoot(string $dir): bool
    {
        $doc = self::documentRoot();

        return $doc !== '' && !QuarantineEntry::inside($doc, $dir) && rtrim($dir, '/') !== $doc;
    }

    private static function documentRoot(): string
    {
        $doc = (string) ($_SERVER['DOCUMENT_ROOT'] ?? ''); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- compared as a path only
        $real = $doc !== '' ? realpath($doc) : false;
        if ($real === false) {
            return '';
        }
        $real = rtrim(wp_normalize_path($real), '/');
        // Only trusted when WordPress is inside it: otherwise it says nothing about this site.
        return QuarantineEntry::inside($real, wp_normalize_path(ABSPATH)) || rtrim(wp_normalize_path(ABSPATH), '/') === $real ? $real : '';
    }

    private static function outsideCandidate(): string
    {
        $doc = self::documentRoot();
        if ($doc === '') {
            return '';
        }
        $parent = dirname($doc);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- a plain check, before any write
        if ($parent === '' || $parent === '/' || !@is_writable($parent)) {
            return '';
        }

        return $parent . '/draco-quarantine-' . substr(hash('sha256', (string) wp_salt('auth') . home_url()), 0, 12);
    }

    private static function uploadsCandidate(): string
    {
        $base = (string) (wp_upload_dir(null, false)['basedir'] ?? '');

        return $base !== '' ? wp_normalize_path($base) . '/draco-quarantine-' . wp_generate_password(20, false, false) : '';
    }

    /** Makes the folder and closes it to the web, in case it can be reached. */
    private static function prepare(string $dir): bool
    {
        if (!wp_mkdir_p($dir) || !wp_is_writable($dir)) {
            return false;
        }
        $deny = "# Draco Insomnis: Guardia's quarantine. Nothing here may be served.\n<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\nDeny from all\n</IfModule>\n";
        // phpcs:disable WordPress.WP.AlternativeFunctions -- Guardia writes its own folder directly, as WP_Filesystem may ask for FTP credentials
        $ok = @file_put_contents($dir . '/.htaccess', $deny) !== false && @file_put_contents($dir . '/index.html', '') !== false;
        @chmod($dir, 0700);
        // phpcs:enable

        return $ok;
    }

    /** @return list<array<string, mixed>> what is in quarantine now, newest first */
    public static function entries(): array
    {
        $dir = self::dir(false);
        if ($dir === '') {
            return [];
        }
        $out = [];
        foreach ((array) glob($dir . '/*.json') as $file) {
            $name = QuarantineEntry::parseName(basename((string) $file));
            $rec = $name !== null ? QuarantineEntry::parseRecord((string) file_get_contents((string) $file)) : null;
            if ($rec === null || !is_file($dir . '/' . QuarantineEntry::base($name['item'], $name['sha256']) . QuarantineEntry::SUFFIX)) {
                continue;
            }
            $out[] = $rec + ['name' => QuarantineEntry::base($name['item'], $name['sha256'])];
        }
        usort($out, static fn (array $a, array $b): int => strcmp((string) $b['at'], (string) $a['at']));

        return $out;
    }

    /**
     * Moves an item's file into quarantine. With $then (docs/adr/0002, «replace with the official
     * copy»), $then(path, permissions) runs once the file is held and puts something else in its place;
     * if it returns a result other than OK, the held file goes back and that result is returned.
     *
     * @param (callable(string, int): string)|null $then
     */
    public static function put(int $itemId, int $userId, string $action = Remediation::QUARANTINE, ?callable $then = null): string
    {
        $item = Store::item($itemId);
        if ($item === null || !in_array($action, Remediation::allowed((string) $item['kind'], (string) $item['fingerprint'], (string) $item['state'], (string) $item['remediation']), true)) {
            return self::NOT_ALLOWED;
        }
        if (!Lock::take($itemId)) {
            return self::BUSY;
        }
        try {
            $kind = (string) $item['kind'];
            $key = (string) $item['item_key'];
            $src = self::source($kind, $key);
            if ($src === '') {
                return is_file(self::root($kind) . '/' . $key) ? self::UNSAFE : self::MISSING;
            }
            $dir = self::dir();
            if ($dir === '') {
                return self::NO_FOLDER;
            }
            $sha = (string) hash_file('sha256', $src);
            $base = $dir . '/' . QuarantineEntry::base($itemId, $sha);
            $rec = [
                'item' => $itemId, 'item_hash' => (string) $item['item_hash'], 'kind' => $kind, 'key' => $key, 'path' => $src,
                'size' => (int) filesize($src), 'perms' => (int) (fileperms($src) & 0777), 'sha256' => $sha,
                'at' => gmdate('Y-m-d H:i:s'), 'by' => $userId, 'where' => self::outsideWebRoot($dir) ? 'outside' : 'uploads',
            ];
            // phpcs:disable WordPress.WP.AlternativeFunctions -- see prepare()
            if (@file_put_contents($base . '.json', QuarantineEntry::record($rec)) === false) {
                return self::MOVE_FAILED;
            }
            if (!self::move($src, $base . QuarantineEntry::SUFFIX, $sha)) {
                @unlink($base . '.json');

                return self::MOVE_FAILED;
            }
            @chmod($base . QuarantineEntry::SUFFIX, 0600);
            @chmod($base . '.json', 0600);
            $done = $then !== null ? $then($src, $rec['perms']) : self::OK;
            if ($done !== self::OK) {
                @unlink($src);
                self::move($base . QuarantineEntry::SUFFIX, $src, $sha);
                @chmod($src, QuarantineEntry::restorePerms($rec['perms']));
                @unlink($base . '.json');

                return $done;
            }
            if (!Store::remediate($itemId, $action, $userId, 'ok', ['sha256' => $sha, 'where' => $rec['where']])) {
                // Someone else acted on it in between: put it back as it was.
                @unlink($src);
                self::move($base . QuarantineEntry::SUFFIX, $src, $sha);
                @chmod($src, QuarantineEntry::restorePerms($rec['perms']));
                @unlink($base . '.json');

                return self::BUSY;
            }
            // phpcs:enable
            if (Remediation::normalise((string) $item['remediation']) === Remediation::BLOCKED) {
                Block::sync(); // the file is gone: its line leaves the .htaccess
            }

            return self::OK;
        } finally {
            Lock::release($itemId);
        }
    }

    /**
     * One entry in quarantine by its name «<item>-<sha256>», or null.
     *
     * @return array<string, mixed>|null
     */
    public static function entry(string $name): ?array
    {
        $parsed = QuarantineEntry::parseName($name . '.json');
        $dir = self::dir(false);
        if ($parsed === null || $dir === '' || !is_file($dir . '/' . $name . QuarantineEntry::SUFFIX) || !is_file($dir . '/' . $name . '.json')) {
            return null;
        }
        $rec = QuarantineEntry::parseRecord((string) file_get_contents($dir . '/' . $name . '.json'));
        if ($rec === null || $rec['item'] !== $parsed['item'] || $rec['sha256'] !== $parsed['sha256']) {
            return null;
        }

        return $rec + ['name' => $name];
    }

    /**
     * Removes a quarantined file for good. Only Package::delete() calls this, after the download (and
     * the code). The record stays, renamed «…deleted.json», with when and who.
     */
    public static function delete(string $name, int $userId): string
    {
        $rec = self::entry($name);
        if ($rec === null) {
            return self::MISSING;
        }
        if (!Lock::take((int) $rec['item'])) {
            return self::BUSY;
        }
        try {
            $base = self::dir(false) . '/' . $name;
            if (!hash_equals((string) $rec['sha256'], (string) hash_file('sha256', $base . QuarantineEntry::SUFFIX))) {
                return self::CHANGED; // not the file that was packed: it is not deleted
            }
            wp_delete_file($base . QuarantineEntry::SUFFIX);
            clearstatcache(true, $base . QuarantineEntry::SUFFIX);
            if (is_file($base . QuarantineEntry::SUFFIX)) {
                return self::MOVE_FAILED;
            }
            $kept = $rec;
            unset($kept['name']);
            // phpcs:disable WordPress.WP.AlternativeFunctions -- see prepare()
            @file_put_contents($base . '.deleted.json', (string) wp_json_encode(['record' => $kept, 'deleted_at' => gmdate('Y-m-d H:i:s'), 'deleted_by' => $userId], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
            @chmod($base . '.deleted.json', 0600);
            // phpcs:enable
            wp_delete_file($base . '.json');
            $item = Store::item((int) $rec['item']);
            $tracked = $item !== null && hash_equals((string) $item['item_hash'], (string) $rec['item_hash'])
                && in_array(Remediation::DELETE, Remediation::allowed((string) $item['kind'], (string) $item['fingerprint'], (string) $item['state'], (string) $item['remediation']), true);
            if ($tracked) {
                Store::remediate((int) $rec['item'], Remediation::DELETE, $userId, 'ok', ['sha256' => (string) $rec['sha256']]);
            } else {
                \DracoInsomnis\Shield\Store::ensureTables();
                \DracoInsomnis\Shield\Store::log('0.0.0.0', '0.0.0.0', Remediation::logEvent(Remediation::DELETE), ['score' => 0, 'verdict' => 'human', 'reasons' => ['guardia']], '', [
                    'item' => $rec['kind'] . '|' . $rec['key'], 'user' => $userId, 'result' => 'ok', 'untracked' => true, 'sha256' => $rec['sha256'],
                ]);
            }

            return self::OK;
        } finally {
            Lock::release((int) $rec['item']);
        }
    }

    /** Puts a quarantined file back where it was, by its entry name «<item>-<sha256>». */
    public static function restore(string $name, int $userId): string
    {
        $parsed = QuarantineEntry::parseName($name . '.json');
        $dir = self::dir(false);
        if ($parsed === null || $dir === '') {
            return self::MISSING;
        }
        $base = $dir . '/' . $name;
        $rec = is_file($base . '.json') && is_file($base . QuarantineEntry::SUFFIX) ? QuarantineEntry::parseRecord((string) file_get_contents($base . '.json')) : null;
        if ($rec === null || $rec['item'] !== $parsed['item'] || $rec['sha256'] !== $parsed['sha256']) {
            return self::MISSING;
        }
        if (!Lock::take($rec['item'])) {
            return self::BUSY;
        }
        try {
            if (!hash_equals($rec['sha256'], (string) hash_file('sha256', $base . QuarantineEntry::SUFFIX))) {
                return self::CHANGED;
            }
            // The item it came from, if Guardia still knows it as this same entry in quarantine.
            $item = Store::item($rec['item']);
            $tracked = $item !== null && hash_equals((string) $item['item_hash'], $rec['item_hash'])
                && in_array(Remediation::RESTORE, Remediation::allowed((string) $item['kind'], (string) $item['fingerprint'], (string) $item['state'], (string) $item['remediation']), true);
            if ($rec['kind'] === Diff::DB) {
                // A database value (docs/adr/0004): written back while nobody edited the cleaned one.
                $done = DbClean::putBack($rec, $base);
                if ($done !== self::OK) {
                    return $done;
                }
            } else {
                $to = self::target($rec['kind'], $rec['key']);
                if ($to === '') {
                    return self::UNSAFE;
                }
                // A core or plugin file put back over the official copy that replaced it: the official one
                // can always be downloaded again. Anything else at that path is not overwritten.
                $official = ($rec['kind'] === Diff::CORE && CoreReplace::isOfficial($rec['key'], $to))
                    || ($rec['kind'] === Diff::PLUGIN_FILE && PluginReplace::isOfficial($rec['key'], $to))
                    || ($rec['kind'] === Diff::THEME_FILE && ThemeReplace::isOfficial($rec['key'], $to));
                if (file_exists($to) && !$official) {
                    return self::TAKEN;
                }
                if (!self::move($base . QuarantineEntry::SUFFIX, $to, $rec['sha256'])) {
                    return self::MOVE_FAILED;
                }
                // phpcs:disable WordPress.WP.AlternativeFunctions -- see prepare()
                @chmod($to, QuarantineEntry::restorePerms($rec['perms']));
                @unlink($base . '.json');
                // phpcs:enable
            }
            if ($tracked) {
                Store::remediate($rec['item'], Remediation::RESTORE, $userId, 'ok', ['sha256' => $rec['sha256']]);
            } else {
                // Guardia was emptied, or a new copy took the item over: the file is back, the record says so.
                \DracoInsomnis\Shield\Store::ensureTables();
                \DracoInsomnis\Shield\Store::log('0.0.0.0', '0.0.0.0', Remediation::logEvent(Remediation::RESTORE), ['score' => 0, 'verdict' => 'human', 'reasons' => ['guardia']], '', [
                    'item' => $rec['kind'] . '|' . $rec['key'], 'user' => $userId, 'result' => 'ok', 'untracked' => true, 'sha256' => $rec['sha256'],
                ]);
            }

            return self::OK;
        } finally {
            Lock::release($rec['item']);
        }
    }

    /** rename() when it can; otherwise copy, check the copy and remove the original. */
    private static function move(string $from, string $to, string $sha): bool
    {
        // phpcs:disable WordPress.WP.AlternativeFunctions -- see prepare()
        if (@rename($from, $to)) {
            return true;
        }
        if (!@copy($from, $to)) {
            return false;
        }
        if (!hash_equals($sha, (string) hash_file('sha256', $to)) || !@unlink($from)) {
            @unlink($to);

            return false;
        }
        // phpcs:enable

        return true;
    }
}
