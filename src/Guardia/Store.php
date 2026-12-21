<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

defined('ABSPATH') || exit;

/**
 * Guardia's two tables (docs/adr/0001), created with dbDelta: no foreign keys, ENUM or JSON columns.
 *
 * items:        one row per watched item («kind|key»), its last fingerprint and state, how often it came back.
 * observations: what each scan found for an item (new, changed, gone, back), the history behind a finding,
 *               and what an administrator did with it (docs/adr/0002: block, quarantine, restore…).
 */
final class Store
{
    private const SCHEMA = 5;
    private const SCHEMA_OPTION = 'draco_guardia_schema';
    public const OPTION_LAST = 'draco_guardia_last_scan';
    public const OPTION_REVIEWED = 'draco_guardia_reviewed';
    /** The WordPress version whose core files were last checked (empty: never). */
    public const OPTION_CORE = 'draco_guardia_core_checked';
    /** When plugin files were last checked against wordpress.org (empty: never; docs/adr/0004). */
    public const OPTION_PLUGINS = 'draco_guardia_plugins_checked';
    /** When the database was first looked at for injected code (empty: never; docs/adr/0004). */
    public const OPTION_DB = 'draco_guardia_db_checked';
    /** When what the site shows to the web was first checked (empty: never; docs/adr/0005). */
    public const OPTION_EXPOSURE = 'draco_guardia_exposure_checked';
    /** When theme files were first checked (empty: never; docs/adr/0011). */
    public const OPTION_THEMES = 'draco_guardia_themes_checked';
    /** The version of each watched theme not on wordpress.org at the last scan: an update is a new baseline for it (docs/adr/0011). */
    public const OPTION_THEME_VERSIONS = 'draco_guardia_theme_versions';
    /** When the pages were first read as a visitor (empty: never; docs/adr/0011). */
    public const OPTION_PAGE = 'draco_guardia_page_checked';
    /** When other options and post meta were first looked at for injected code (empty: never; docs/adr/0011). */
    public const OPTION_DB_WIDE = 'draco_guardia_db_wide_checked';
    /** docs/adr/0012: when every installed theme was first compared (not only the active one and its parent). */
    public const OPTION_THEMES_ALL = 'draco_guardia_themes_all_checked';
    /** The last seal of the record (docs/adr/0004), kept apart from the table it seals. */
    public const OPTION_SEAL = 'draco_guardia_seal';
    /** docs/adr/0024: entries about a finding, not findings. */
    public const ORIGIN = 'origin';
    public const MINE = 'mine';
    private const SEAL_LOCK = 'draco_guardia_seal_lock';

    public static function items(): string
    {
        global $wpdb;

        return $wpdb->prefix . 'draco_guardia_items';
    }

    public static function observations(): string
    {
        global $wpdb;

        return $wpdb->prefix . 'draco_guardia_observations';
    }

    public static function ensure(): void
    {
        if ((int) get_option(self::SCHEMA_OPTION, 0) >= self::SCHEMA) {
            return;
        }
        global $wpdb;
        require_once ABSPATH . 'wp-admin/includes/upgrade.php';
        $c = $wpdb->get_charset_collate();
        dbDelta('CREATE TABLE ' . self::items() . " (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  kind varchar(20) NOT NULL,
  item_key varchar(400) NOT NULL,
  item_hash char(40) NOT NULL,
  label varchar(255) NOT NULL DEFAULT '',
  fingerprint varchar(64) NOT NULL DEFAULT '',
  state varchar(12) NOT NULL,
  back_count int(10) unsigned NOT NULL DEFAULT 0,
  origin varchar(10) NOT NULL,
  first_seen datetime NOT NULL,
  last_seen datetime NOT NULL,
  missing_since datetime DEFAULT NULL,
  remediation varchar(12) NOT NULL DEFAULT 'none',
  remediated_at datetime DEFAULT NULL,
  remediated_by bigint(20) unsigned NOT NULL DEFAULT 0,
  block_path varchar(400) NOT NULL DEFAULT '',
  PRIMARY KEY  (id),
  UNIQUE KEY item_hash (item_hash),
  KEY state (state)
) $c;");
        dbDelta('CREATE TABLE ' . self::observations() . " (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  item_id bigint(20) unsigned NOT NULL,
  event varchar(12) NOT NULL,
  severity varchar(10) NOT NULL,
  back_count int(10) unsigned NOT NULL DEFAULT 0,
  observed_at datetime NOT NULL,
  details varchar(255) NOT NULL DEFAULT '',
  seal char(64) NOT NULL DEFAULT '',
  PRIMARY KEY  (id),
  KEY item_id (item_id),
  KEY observed_at (observed_at)
) $c;");
        update_option(self::SCHEMA_OPTION, self::SCHEMA, false);
    }

    /** @return array<string, array{state: string, fp: string, back: int, rem: string}> «kind|key» => stored */
    public static function known(): array
    {
        global $wpdb;
        $out = [];
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Guardia's own table
        foreach ((array) $wpdb->get_results($wpdb->prepare('SELECT kind, item_key, fingerprint, state, back_count, remediation FROM %i', self::items()), ARRAY_A) as $r) {
            $out[$r['kind'] . '|' . $r['item_key']] = ['state' => (string) $r['state'], 'fp' => (string) $r['fingerprint'], 'back' => (int) $r['back_count'], 'rem' => (string) $r['remediation']];
        }

        return $out;
    }

    /**
     * Writes one scan: the items' new state and an observation for every event.
     *
     * @param list<array{id: string, event: string, state: string, back: int, severity: string, fp: string, origin?: string, change?: int}> $events
     * @param array<string, array{fp: string}> $seen   everything found by the scan
     * @param array<string, string>            $labels
     * @return array<int, int> index of the event => its observation
     */
    public static function apply(array $events, array $seen, array $labels, bool $restore): array
    {
        $written = [];
        global $wpdb;
        $now = current_time('mysql', true);
        // phpcs:disable WordPress.DB.DirectDatabaseQuery -- Guardia's own tables
        foreach ($events as $i => $e) {
            $kind = Diff::kindOf($e['id']);
            $key = Diff::keyOf($e['id']);
            $hash = sha1($e['id']);
            $label = substr((string) ($labels[$e['id']] ?? $key), 0, 255);
            $itemId = (int) $wpdb->get_var($wpdb->prepare('SELECT id FROM %i WHERE item_hash = %s', self::items(), $hash));
            if ($itemId === 0) {
                $wpdb->insert(self::items(), [
                    'kind' => $kind, 'item_key' => substr($key, 0, 400), 'item_hash' => $hash, 'label' => $label, 'fingerprint' => $e['fp'],
                    'state' => $e['state'], 'back_count' => $e['back'], 'origin' => $e['event'] === Diff::BASELINE ? 'baseline' : 'new',
                    'first_seen' => $now, 'last_seen' => $now,
                ]);
                $itemId = (int) $wpdb->insert_id;
            } else {
                $row = ['state' => $e['state'], 'back_count' => $e['back'], 'fingerprint' => $e['fp'], 'label' => $label];
                if ($e['event'] === Diff::BACK || $e['event'] === Diff::CHANGED) {
                    $was = (string) $wpdb->get_var($wpdb->prepare('SELECT remediation FROM %i WHERE id = %d', self::items(), $itemId));
                    $row['remediation'] = Remediation::afterScan($was, $e['event'], $kind);
                }
                if ($e['event'] === Diff::GONE || $e['state'] === Diff::MISSING) {
                    $row['missing_since'] = $now;
                } else {
                    $row['last_seen'] = $now;
                    $row['missing_since'] = null;
                }
                $wpdb->update(self::items(), $row, ['id' => $itemId]);
            }
            // A restored backup: the returns are recorded but marked, and alerted once as a restore.
            $severity = $restore && $e['event'] === Diff::BACK ? Diff::INFO : $e['severity'];
            // A task Draco took off that WP-Cron put back is taken off again (Scanner::takenOffAgain).
            $details = $e['event'] === Remediation::UNSCHEDULE ? substr($label . ' · ' . __('unscheduled again', 'draco-insomnis'), 0, 255) : $label;
            $written[$i] = self::observe(['item_id' => $itemId, 'event' => $restore && $e['event'] === Diff::BACK ? Diff::RESTORE : $e['event'], 'severity' => $severity, 'back_count' => $e['back'], 'observed_at' => $now, 'details' => $details]);
            if (!in_array($e['origin'] ?? '', ['', Origin::BEFORE], true)) {
                self::noteOrigin($itemId, $written[$i], $e['origin'], (int) ($e['change'] ?? 0));
            }
        }
        // After the events every item not missing is one this scan saw: «last seen» moves for all of them.
        $wpdb->query($wpdb->prepare('UPDATE %i SET last_seen = %s WHERE state <> %s', self::items(), $now, Diff::MISSING));
        // phpcs:enable

        return $written;
    }

    /**
     * The origin of a finding (docs/adr/0024), as one more sealed entry: «<observation> <origin> <change>».
     * The finding itself is not touched, so a later answer never hides what it was at first.
     */
    public static function noteOrigin(int $itemId, int $observation, string $origin, int $change): void
    {
        if ($itemId > 0 && $observation > 0) {
            self::observe(['item_id' => $itemId, 'event' => self::ORIGIN, 'severity' => Diff::INFO, 'back_count' => 0, 'observed_at' => current_time('mysql', true), 'details' => $observation . ' ' . $origin . ' ' . $change]);
        }
    }

    /** «It was me»: «<observation> <how they confirmed it> <user name>». */
    public static function noteMine(int $itemId, int $observation, string $how, string $login): void
    {
        self::observe(['item_id' => $itemId, 'event' => self::MINE, 'severity' => Diff::INFO, 'back_count' => 0, 'observed_at' => current_time('mysql', true), 'details' => $observation . ' ' . $how . ' ' . $login]);
    }

    /**
     * What is known about the origin of the findings of some items: the last word on each.
     *
     * @param list<int> $items
     * @return array<int, array{origin: string, change: int, mine: array{who: string, how: string, at: string}|null}> by observation
     */
    public static function originNotes(array $items): array
    {
        global $wpdb;
        $out = [];
        foreach (array_chunk(array_map('intval', $items), 500) as $some) {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery,WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare,WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Guardia's own table; one %d per item
            foreach ((array) $wpdb->get_results($wpdb->prepare('SELECT event, observed_at, details FROM %i WHERE item_id IN (' . implode(',', array_fill(0, count($some), '%d')) . ") AND event IN ('origin', 'mine') ORDER BY id", self::observations(), ...$some), ARRAY_A) as $r) {
                $p = explode(' ', (string) $r['details'], 3);
                $id = (int) $p[0];
                $out[$id] ??= ['origin' => '', 'change' => 0, 'mine' => null];
                if ($r['event'] === self::ORIGIN) {
                    $out[$id]['origin'] = $p[1] ?? '';
                    $out[$id]['change'] = (int) ($p[2] ?? 0);
                } else {
                    $out[$id]['mine'] = ['how' => $p[1] ?? '', 'who' => $p[2] ?? '', 'at' => (string) $r['observed_at']];
                }
            }
        }

        return $out;
    }

    /**
     * New labels for the items of one kind that this scan saw: a scheduled task now names its plugin
     * («UpdraftPlus (not installed) · updraft_backup») even if nothing happened to it.
     *
     * @param array<string, string> $labels «kind|key» => label
     */
    public static function relabel(array $labels, string $kind): void
    {
        global $wpdb;
        foreach ($labels as $id => $label) {
            if (Diff::kindOf((string) $id) !== $kind) {
                continue;
            }
            $label = substr((string) $label, 0, 255);
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Guardia's own table
            $wpdb->query($wpdb->prepare('UPDATE %i SET label = %s WHERE item_hash = %s AND label <> %s', self::items(), $label, sha1((string) $id), $label));
        }
    }

    /**
     * @param list<int> $only these observations; empty: the latest
     * @return list<array<string, mixed>> the latest observations that matter (not «gone», not baseline info)
     */
    public static function findings(int $limit = 100, array $only = []): array
    {
        global $wpdb;
        $these = $only === [] ? '' : ' AND o.id IN (' . implode(',', array_map('intval', $only)) . ')';

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery,WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Guardia's own tables; $these holds only integers
        return (array) $wpdb->get_results($wpdb->prepare(
            "SELECT o.id, o.event, o.severity, o.observed_at, o.details, o.back_count, i.id item_id, i.kind, i.item_key, i.state, i.fingerprint, i.remediation FROM %i o JOIN %i i ON i.id = o.item_id
             WHERE o.event NOT IN ('baseline', 'gone', 'block', 'unblock', 'quarantine', 'restore_file', 'replace_core', 'delete', 'replace_file', 'clean_db', 'revoke_admin', 'restore_role', 'deactivate', 'activate', 'unschedule', 'reschedule', 'fix', 'unfix', 'accept', 'unaccept', 'origin', 'mine')$these ORDER BY o.id DESC LIMIT %d",
            self::observations(),
            self::items(),
            $limit
        ), ARRAY_A);
    }

    /**
     * The items of one kind under a key prefix that are still there and that nobody acted on (docs/adr/0012:
     * the watched files of a theme that is being trusted).
     *
     * @return list<int>
     */
    public static function openUnder(string $kind, string $keyPrefix, int $limit = 5000): array
    {
        global $wpdb;

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Guardia's own table
        return array_map('intval', (array) $wpdb->get_col($wpdb->prepare(
            "SELECT id FROM %i WHERE kind = %s AND item_key LIKE %s AND state = %s AND remediation = 'none' ORDER BY id LIMIT %d",
            self::items(),
            $kind,
            $wpdb->esc_like($keyPrefix) . '%',
            Diff::PRESENT,
            $limit
        )));
    }

    /** @return array<string, mixed>|null one item */
    public static function item(int $id): ?array
    {
        global $wpdb;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Guardia's own table
        $row = $wpdb->get_row($wpdb->prepare('SELECT * FROM %i WHERE id = %d', self::items(), $id), ARRAY_A);

        return is_array($row) ? $row : null;
    }

    /**
     * Records what an administrator did with an item (docs/adr/0002): its remediation, its detection
     * state, one observation and one entry in Draco's log. Refuses an action the item does not offer
     * now, so a stale form or a second administrator acting at the same time cannot apply it twice.
     *
     * @param array<string, scalar> $fields extra details for the log
     * @return bool false when the action is not allowed for the item as it is now
     */
    public static function remediate(int $itemId, string $action, int $userId, string $result = 'ok', array $fields = [], string $blockPath = ''): bool
    {
        $item = self::item($itemId);
        if ($item === null) {
            return false;
        }
        $from = Remediation::normalise((string) $item['remediation']);
        $to = Remediation::after($from, $action);
        $offered = array_merge(Remediation::allowed((string) $item['kind'], (string) $item['fingerprint'], (string) $item['state'], $from), Remediation::acceptance((string) $item['kind'], (string) $item['fingerprint'], (string) $item['state'], $from));
        if ($to === null || !in_array($action, $offered, true)) {
            return false;
        }
        global $wpdb;
        $now = current_time('mysql', true);
        $state = Remediation::stateAfter((string) $item['state'], $action, (string) $item['kind']);
        $row = ['remediation' => $to, 'remediated_at' => $now, 'remediated_by' => $userId, 'state' => $state];
        if ($action === Remediation::BLOCK || $blockPath !== '') {
            $row['block_path'] = substr($blockPath, 0, 400);
        }
        if ($state === Diff::MISSING && (string) $item['state'] !== Diff::MISSING) {
            $row['missing_since'] = $now;
        } elseif ($state === Diff::PRESENT) {
            $row['missing_since'] = null;
            $row['last_seen'] = $now;
        }
        // phpcs:disable WordPress.DB.DirectDatabaseQuery -- Guardia's own tables
        // Only if nobody changed it in between: the row still has the remediation this action starts from.
        $done = $wpdb->update(self::items(), $row, ['id' => $itemId, 'remediation' => (string) $item['remediation']]);
        if ($done !== 1) {
            return false;
        }
        // phpcs:enable
        self::observe(['item_id' => $itemId, 'event' => $action, 'severity' => Diff::INFO, 'back_count' => (int) $item['back_count'], 'observed_at' => $now, 'details' => (string) $item['label']]);
        \DracoInsomnis\Shield\Store::ensureTables();
        $ip = '0.0.0.0';
        \DracoInsomnis\Shield\Store::log($ip, $ip, Remediation::logEvent($action), ['score' => 0, 'verdict' => 'human', 'reasons' => ['guardia']], '', array_merge([
            'item' => (string) $item['kind'] . '|' . (string) $item['item_key'],
            'user' => $userId,
            'from' => $from,
            'to' => $to,
            'result' => $result,
            // A copy of the record's last seal outside Guardia's tables (docs/adr/0004).
            'seal' => Seal::short(self::seal()),
        ], $fields));

        return true;
    }

    /**
     * Writes one observation and seals it (docs/adr/0004): the seal is computed from the row as the
     * database stored it (read back), chained to the last one, under a short lock so two writers do not
     * fork the chain.
     *
     * @param array{item_id: int, event: string, severity: string, back_count: int, observed_at: string, details: string} $row
     * @return int its id, or 0
     */
    private static function observe(array $row): int
    {
        global $wpdb;
        $row['details'] = function_exists('mb_substr') ? mb_substr($row['details'], 0, 255, 'UTF-8') : substr($row['details'], 0, 255);
        $locked = self::sealLock();
        try {
            // phpcs:disable WordPress.DB.DirectDatabaseQuery -- Guardia's own table
            if ($wpdb->insert(self::observations(), $row) === false) {
                return 0;
            }
            $id = (int) $wpdb->insert_id;
            $stored = $wpdb->get_row($wpdb->prepare('SELECT item_id, event, severity, back_count, observed_at, details FROM %i WHERE id = %d', self::observations(), $id), ARRAY_A);
            $seal = Seal::next(self::seal(), is_array($stored) ? $stored : $row);
            $wpdb->update(self::observations(), ['seal' => $seal], ['id' => $id]);
            // phpcs:enable
            update_option(self::OPTION_SEAL, $seal, false);
        } finally {
            if ($locked) {
                delete_option(self::SEAL_LOCK);
            }
        }

        return $id;
    }

    /** The last seal, read past the object cache (another request may have sealed since). */
    public static function seal(): string
    {
        global $wpdb;

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- the freshest value, not a cached one
        return (string) $wpdb->get_var($wpdb->prepare('SELECT option_value FROM %i WHERE option_name = %s', $wpdb->options, self::OPTION_SEAL));
    }

    /** Waits up to 3 seconds for the seal; true when this request holds it. */
    private static function sealLock(): bool
    {
        for ($i = 0; $i < 60; $i++) {
            if (add_option(self::SEAL_LOCK, (string) (time() + 30), '', false)) {
                return true;
            }
            if ((int) get_option(self::SEAL_LOCK, 0) < time()) {
                delete_option(self::SEAL_LOCK);
                continue;
            }
            usleep(50000);
        }

        return false;
    }

    /**
     * Checks the whole record against its seals.
     *
     * @return array{sealed: int, unsealed: int, broken: int, last: string, head_ok: bool}
     */
    public static function verifySeal(): array
    {
        return Seal::verify(self::sealRows(), self::seal());
    }

    /** @return \Generator<array<string, mixed>> every observation in order, a thousand at a time */
    private static function sealRows(): \Generator
    {
        global $wpdb;
        $after = 0;
        do {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Guardia's own table
            $rows = (array) $wpdb->get_results($wpdb->prepare('SELECT id, item_id, event, severity, back_count, observed_at, details, seal FROM %i WHERE id > %d ORDER BY id LIMIT 1000', self::observations(), $after), ARRAY_A);
            foreach ($rows as $r) {
                $after = (int) $r['id'];
                yield $r;
            }
        } while (count($rows) === 1000);
    }

    public static function idOf(string $id): int
    {
        global $wpdb;

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Guardia's own table
        return (int) $wpdb->get_var($wpdb->prepare('SELECT id FROM %i WHERE item_hash = %s', self::items(), sha1($id)));
    }

    /** @return list<string> the paths, relative to the .htaccess folder, of what is blocked now */
    public static function blockedPaths(): array
    {
        global $wpdb;

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Guardia's own table
        return array_map('strval', (array) $wpdb->get_col($wpdb->prepare("SELECT block_path FROM %i WHERE remediation IN ('blocked', 'fixed') AND block_path <> '' ORDER BY id", self::items())));
    }

    /** @return list<array<string, mixed>> everything Guardia recorded about one item, oldest first */
    public static function history(int $itemId): array
    {
        global $wpdb;

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Guardia's own table
        return (array) $wpdb->get_results($wpdb->prepare('SELECT event, severity, back_count, observed_at, details FROM %i WHERE item_id = %d ORDER BY id', self::observations(), $itemId), ARRAY_A);
    }

    /**
     * What Guardia switched off and can switch on again (docs/adr/0004), and the exposures it blocked or
     * fixed (docs/adr/0005): once fixed they are no longer seen, so their undo lives here. Newest first.
     *
     * @return list<array<string, mixed>>
     */
    public static function switchedOff(): array
    {
        global $wpdb;

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Guardia's own table
        return (array) $wpdb->get_results($wpdb->prepare(
            "SELECT id item_id, kind, item_key, label, state, fingerprint, remediation, remediated_at, remediated_by FROM %i WHERE remediation IN ('revoked', 'deactivated', 'unscheduled', 'fixed') OR (kind = 'exposure' AND remediation = 'blocked') ORDER BY remediated_at DESC, id DESC",
            self::items()
        ), ARRAY_A);
    }

    /** @return list<array<string, mixed>> what administrators did, newest first */
    public static function actions(int $limit = 50): array
    {
        global $wpdb;

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Guardia's own tables
        return (array) $wpdb->get_results($wpdb->prepare(
            "SELECT o.event, o.observed_at, o.details, i.kind, i.item_key, i.remediation, i.remediated_by FROM %i o JOIN %i i ON i.id = o.item_id
             WHERE o.event IN ('block', 'unblock', 'quarantine', 'restore_file', 'replace_core', 'delete', 'replace_file', 'clean_db', 'revoke_admin', 'restore_role', 'deactivate', 'activate', 'unschedule', 'reschedule', 'fix', 'unfix', 'accept', 'unaccept') ORDER BY o.id DESC LIMIT %d",
            self::observations(),
            self::items(),
            $limit
        ), ARRAY_A);
    }

    /** @return list<array<string, mixed>> what the first scan accepted, for the one-time review */
    public static function baseline(): array
    {
        global $wpdb;

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Guardia's own tables
        return (array) $wpdb->get_results($wpdb->prepare(
            "SELECT i.id item_id, i.kind, i.item_key, i.label, i.state, i.fingerprint, i.remediation, o.severity FROM %i i LEFT JOIN %i o ON o.item_id = i.id AND o.event = 'baseline'
             WHERE i.origin = 'baseline' ORDER BY FIELD(i.kind, 'page', 'exposure', 'core', 'db', 'admin', 'mu_plugin', 'dropin', 'upload_php', 'plugin_file', 'theme_file', 'cron', 'critical', 'plugin'), IF(i.kind = 'cron', i.label, i.item_key), i.item_key",
            self::items(),
            self::observations()
        ), ARRAY_A);
    }

    /** @return array<string, int> items per kind */
    public static function counts(): array
    {
        global $wpdb;
        $out = [];
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Guardia's own table
        foreach ((array) $wpdb->get_results($wpdb->prepare("SELECT kind, COUNT(*) n FROM %i WHERE state <> 'missing' GROUP BY kind", self::items()), ARRAY_A) as $r) {
            $out[(string) $r['kind']] = (int) $r['n'];
        }

        return $out;
    }

    /** Back to nothing: the next scan becomes the baseline again. */
    public static function reset(): void
    {
        global $wpdb;
        // The old chain ends here: its last seal goes to Draco's log, so the reset itself is on record.
        if (self::seal() !== '') {
            \DracoInsomnis\Shield\Store::ensureTables();
            \DracoInsomnis\Shield\Store::log('0.0.0.0', '0.0.0.0', 'guardia:reset', ['score' => 0, 'verdict' => 'human', 'reasons' => ['guardia']], '', ['user' => get_current_user_id(), 'seal' => self::seal()]);
        }
        delete_option(self::OPTION_SEAL);
        // phpcs:disable WordPress.DB.DirectDatabaseQuery,WordPress.DB.DirectDatabaseQuery.SchemaChange -- Guardia's own tables
        $wpdb->query($wpdb->prepare('TRUNCATE TABLE %i', self::items()));
        $wpdb->query($wpdb->prepare('TRUNCATE TABLE %i', self::observations()));
        // phpcs:enable
        delete_option(self::OPTION_LAST);
        delete_option(self::OPTION_CORE);
        delete_option(self::OPTION_PLUGINS);
        delete_option(self::OPTION_DB);
        delete_option(self::OPTION_EXPOSURE);
        delete_option(self::OPTION_THEMES);
        delete_option(self::OPTION_THEME_VERSIONS);
        delete_option(self::OPTION_PAGE);
        delete_option(self::OPTION_DB_WIDE);
        delete_option(self::OPTION_THEMES_ALL);
        delete_option(self::OPTION_REVIEWED);
        delete_option(Origins::OPTION_SEEN);
        delete_option(Origins::OPTION_CHECKING);
    }
}
