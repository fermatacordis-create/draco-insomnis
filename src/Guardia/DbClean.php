<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

defined('ABSPATH') || exit;

/**
 * Code injected into the database (docs/adr/0004): where Guardia looks, and «Remove the injected code».
 *
 * Items are «db|post-<ID>» (the content of a post of any type but revisions), «db|option-<name>» for the
 * text and HTML widgets, and «db|option-siteurl» / «db|option-home», which are reported when they
 * change and never touched. Cleaning keeps the whole previous value in Guardia's quarantine (as a file
 * would be kept) and then removes only the fragments Inject found, refusing when they are not the ones
 * of the scan. «Put back» writes the previous value again only while the current one is still the
 * cleaned one.
 */
final class DbClean
{
    /** Options whose values are HTML a visitor sees. */
    public const WIDGETS = ['widget_text', 'widget_custom_html', 'widget_block'];
    /** The site's address: reported only. */
    public const ADDRESS = ['siteurl', 'home'];
    /** Posts read per scan, at most (pre-selected in SQL). */
    private const MAX_POSTS = 2000;

    public const CHANGED = 'changed';
    public const WRITE_FAILED = 'write_failed';

    /**
     * What one scan finds, as Inventory items.
     *
     * @param array<string, string> $labels
     * @return array<string, array{fp: string, danger: bool}>
     */
    public static function items(array &$labels): array
    {
        global $wpdb;
        $out = [];
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- a read-only scan; only rows that may hold a script or an iframe
        $rows = (array) $wpdb->get_results($wpdb->prepare(
            "SELECT ID, post_title, post_type, post_content FROM %i WHERE post_type <> 'revision' AND post_status NOT IN ('trash', 'auto-draft') AND (post_content LIKE %s OR post_content LIKE %s) ORDER BY ID LIMIT %d",
            $wpdb->posts,
            '%' . $wpdb->esc_like('<script') . '%',
            '%' . $wpdb->esc_like('<iframe') . '%',
            self::MAX_POSTS
        ), ARRAY_A);
        foreach ($rows as $r) {
            $hits = Inject::find((string) $r['post_content']);
            if ($hits !== []) {
                $id = Diff::DB . '|post-' . (int) $r['ID'];
                $out[$id] = ['fp' => Inject::fingerprint($hits), 'danger' => true];
                $labels[$id] = self::postLabel((string) $r['post_title'], (string) $r['post_type'], (int) $r['ID']) . ' · ' . implode(', ', Inject::rules($hits));
            }
        }
        foreach (self::WIDGETS as $name) {
            $now = self::read('option-' . $name);
            $hits = $now !== null ? Inject::findDeep($now['value']) : [];
            if ($hits !== []) {
                $id = Diff::DB . '|option-' . $name;
                $out[$id] = ['fp' => Inject::fingerprint($hits), 'danger' => true];
                $labels[$id] = $name . ' · ' . implode(', ', Inject::rules($hits));
            }
        }
        foreach (self::ADDRESS as $name) {
            $now = self::read('option-' . $name);
            if ($now !== null) {
                $id = Diff::DB . '|option-' . $name;
                $out[$id] = ['fp' => 'address:' . substr(hash('sha256', $now['raw']), 0, 48), 'danger' => false];
                $labels[$id] = $name . ' · ' . substr($now['raw'], 0, 200);
            }
        }

        return $out;
    }

    /**
     * The fragments «Remove the injected code» would take out now (what the screen shows first).
     *
     * @return list<array{fragment: string, rule: string}>
     */
    public static function preview(string $key): array
    {
        $now = self::read($key);

        return $now !== null ? self::hits($key, $now) : [];
    }

    public static function run(int $itemId, int $userId): string
    {
        $item = Store::item($itemId);
        if ($item === null || (string) $item['kind'] !== Diff::DB || !in_array(Remediation::CLEAN_DB, Remediation::allowed(Diff::DB, (string) $item['fingerprint'], (string) $item['state'], (string) $item['remediation']), true)) {
            return Quarantine::NOT_ALLOWED;
        }
        if (!Lock::take($itemId)) {
            return Quarantine::BUSY;
        }
        try {
            $key = (string) $item['item_key'];
            $now = self::read($key);
            if ($now === null) {
                return Quarantine::MISSING;
            }
            $hits = self::hits($key, $now);
            // Only what the administrator saw: if the injection changed since the scan, scan again first.
            if ($hits === [] || !hash_equals((string) $item['fingerprint'], Inject::fingerprint($hits))) {
                return self::CHANGED;
            }
            $dir = Quarantine::dir();
            if ($dir === '') {
                return Quarantine::NO_FOLDER;
            }
            $clean = str_starts_with($key, 'post-') ? (string) Inject::clean($now['raw']) : (string) maybe_serialize(Inject::clean($now['value']));
            $sha = hash('sha256', $now['raw']);
            $base = $dir . '/' . QuarantineEntry::base($itemId, $sha);
            $rec = [
                'item' => $itemId, 'item_hash' => (string) $item['item_hash'], 'kind' => Diff::DB, 'key' => $key, 'path' => self::where($key),
                'size' => strlen($now['raw']), 'perms' => 0, 'sha256' => $sha, 'at' => gmdate('Y-m-d H:i:s'), 'by' => $userId,
                'where' => Quarantine::outsideWebRoot($dir) ? 'outside' : 'uploads', 'after' => hash('sha256', $clean), 'removed' => count($hits),
            ];
            // phpcs:disable WordPress.WP.AlternativeFunctions -- Guardia's own quarantine folder, as Quarantine::put()
            if (@file_put_contents($base . QuarantineEntry::SUFFIX, $now['raw']) === false || @file_put_contents($base . '.json', QuarantineEntry::record($rec)) === false) {
                @unlink($base . QuarantineEntry::SUFFIX);
                @unlink($base . '.json');

                return Quarantine::MOVE_FAILED;
            }
            @chmod($base . QuarantineEntry::SUFFIX, 0600);
            @chmod($base . '.json', 0600);
            if (!self::write($key, $clean)) {
                @unlink($base . QuarantineEntry::SUFFIX);
                @unlink($base . '.json');

                return self::WRITE_FAILED;
            }
            if (!Store::remediate($itemId, Remediation::CLEAN_DB, $userId, 'ok', ['sha256' => $sha, 'removed' => count($hits), 'rules' => implode(',', Inject::rules($hits))])) {
                self::write($key, $now['raw']);
                @unlink($base . QuarantineEntry::SUFFIX);
                @unlink($base . '.json');

                return Quarantine::BUSY;
            }
            // phpcs:enable

            return Quarantine::OK;
        } finally {
            Lock::release($itemId);
        }
    }

    /**
     * Writes the value kept in quarantine back (Quarantine::restore() calls this for a database entry,
     * under its lock, after checking the kept copy's SHA-256).
     *
     * @param array<string, mixed> $rec
     */
    public static function putBack(array $rec, string $base): string
    {
        $key = (string) $rec['key'];
        $now = self::read($key);
        if ($now === null) {
            return Quarantine::MISSING;
        }
        // Someone edited it after the cleaning: their text is not overwritten.
        if (!hash_equals((string) ($rec['after'] ?? ''), hash('sha256', $now['raw']))) {
            return Quarantine::TAKEN;
        }
        $raw = (string) file_get_contents($base . QuarantineEntry::SUFFIX);
        if (!self::write($key, $raw)) {
            return Quarantine::MOVE_FAILED;
        }
        wp_delete_file($base . QuarantineEntry::SUFFIX);
        wp_delete_file($base . '.json');

        return Quarantine::OK;
    }

    /**
     * The stored value of an item, raw as in the database and as PHP reads it; null when it is gone or
     * the key is not one Guardia makes.
     *
     * @return array{raw: string, value: mixed}|null
     */
    public static function read(string $key): ?array
    {
        global $wpdb;
        if (preg_match('/^post-(\d+)$/', $key, $m) === 1) {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- the exact stored text, without filters
            $raw = $wpdb->get_var($wpdb->prepare('SELECT post_content FROM %i WHERE ID = %d', $wpdb->posts, (int) $m[1]));

            return is_string($raw) ? ['raw' => $raw, 'value' => $raw] : null;
        }
        $name = self::option($key);
        if ($name === '') {
            return null;
        }
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- the exact stored text, without filters or cache
        $raw = $wpdb->get_var($wpdb->prepare('SELECT option_value FROM %i WHERE option_name = %s', $wpdb->options, $name));

        return is_string($raw) ? ['raw' => $raw, 'value' => maybe_unserialize($raw)] : null;
    }

    /** @param array{raw: string, value: mixed} $now @return list<array{fragment: string, rule: string}> */
    private static function hits(string $key, array $now): array
    {
        if (in_array(self::option($key), self::ADDRESS, true)) {
            return [];
        }

        return str_starts_with($key, 'post-') ? Inject::find($now['raw']) : Inject::findDeep($now['value']);
    }

    private static function write(string $key, string $raw): bool
    {
        global $wpdb;
        if (preg_match('/^post-(\d+)$/', $key, $m) === 1) {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- only this column, without running the save hooks of whatever injected it
            $ok = $wpdb->update($wpdb->posts, ['post_content' => $raw], ['ID' => (int) $m[1]]) !== false;
            clean_post_cache((int) $m[1]);

            return $ok;
        }
        $name = self::option($key);
        if ($name === '' || in_array($name, self::ADDRESS, true)) {
            return false;
        }
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- the exact text kept in quarantine, without serialising it twice
        $ok = $wpdb->update($wpdb->options, ['option_value' => $raw], ['option_name' => $name]) !== false;
        wp_cache_delete($name, 'options');
        wp_cache_delete('alloptions', 'options');
        wp_cache_delete('notoptions', 'options');

        return $ok;
    }

    /** The option name of «option-<name>», only for the options Guardia looks at; '' otherwise. */
    private static function option(string $key): string
    {
        $name = str_starts_with($key, 'option-') ? substr($key, 7) : '';

        return in_array($name, array_merge(self::WIDGETS, self::ADDRESS), true) ? $name : '';
    }

    private static function where(string $key): string
    {
        global $wpdb;

        return str_starts_with($key, 'post-') ? $wpdb->posts . '.post_content #' . substr($key, 5) : $wpdb->options . '.' . substr($key, 7);
    }

    private static function postLabel(string $title, string $type, int $id): string
    {
        return ($title !== '' ? $title : __('(no title)', 'draco-insomnis')) . ' (' . $type . ' #' . $id . ')';
    }
}
