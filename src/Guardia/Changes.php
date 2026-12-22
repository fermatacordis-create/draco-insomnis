<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

use DracoInsomnis\Input;
use DracoInsomnis\Login\StepUp;

defined('ABSPATH') || exit;

/**
 * The record of what changed the site's code and its privileged accounts (docs/adr/0024, step 1).
 *
 * One row for each plugin or theme installed, updated, activated, deleted or edited, each WordPress update
 * and each privileged role given: who, how it ran, the confirmation it belongs to (Login\StepUp) and what
 * it left, as a version and a digest of the code. It asks nothing and stops nothing: Guardia\Origins reads
 * it to say whether a change Vigía finds was confirmed, automatic or neither.
 *
 * A row is written as soon as the operation succeeds («pending») and completed at the end of the request,
 * when nothing is changing the files any more. What does not fit in the time is left to a scheduled task.
 * Completing a row seals it, chained to the one before, like Vigía's own record (docs/adr/0004).
 */
final class Changes
{
    public const HOOK = 'draco_changes_finish';
    public const OPTION_SCHEMA = 'draco_changes_schema';
    public const OPTION_SEAL = 'draco_changes_seal';
    private const LOCK = 'draco_changes_lock';
    public const OPTION_PRUNED = 'draco_changes_pruned';
    private const SCHEMA = 2;

    // Written out, not Origin::PENDING: an update can replace Origin.php before this request ends.
    public const PENDING = 'pending';
    public const DONE = 'done';
    /** The files could not be read, or not in time: there is no digest to compare with. */
    public const PARTIAL = 'partial';
    /** What was changed was no longer there when the row was completed. */
    public const GONE = 'gone';
    /** A year after, for what is no longer on the site: only its place in the chain is left. */
    public const EMPTIED = 'emptied';
    private const KEEP = 366 * DAY_IN_SECONDS;
    private const PRUNE_AT_ONCE = 200;

    /** Seconds for the digests at the end of the request, and in the scheduled task. */
    private const BUDGET = 3.0;
    private const BUDGET_CRON = 15.0;
    private const MAX_TRIES = 3;

    /** @var list<int> rows of this request still to complete */
    private static array $mine = [];
    /** @var array<string, string> «plugin|folder» => the version there before the operation; «role|user|role» => its row */
    private static array $before = [];
    /** @var array{path: string, sha: string, kind: string, target: string, file: string, version: string}|null the file open in the editor */
    private static ?array $editing = null;

    public static function register(): void
    {
        add_filter('upgrader_source_selection', [self::class, 'unpacked'], PHP_INT_MAX, 4);
        add_filter('upgrader_post_install', [self::class, 'installed'], PHP_INT_MAX, 3);
        add_action('_core_updated_successfully', [self::class, 'core']);
        add_action('activated_plugin', [self::class, 'pluginActivated']);
        add_action('delete_plugin', [self::class, 'pluginDeleting']);
        add_action('deleted_plugin', [self::class, 'pluginDeleted'], 10, 2);
        add_action('delete_theme', [self::class, 'themeDeleting']);
        add_action('deleted_theme', [self::class, 'themeDeleted'], 10, 2);
        add_action('switch_theme', [self::class, 'themeActivated'], 10, 2);
        add_action('set_user_role', [self::class, 'roleSet'], 10, 3);
        add_action('add_user_role', [self::class, 'roleAdded'], 10, 2);
        add_action('granted_super_admin', [self::class, 'superAdmin']);
        // After StepUp's gate (1): a request it sends to confirm first never gets here.
        add_action('admin_init', [self::class, 'editorOpen'], 2);
        add_action('shutdown', [self::class, 'close'], 5);
        add_action(self::HOOK, [self::class, 'later']);
    }

    public static function table(): string
    {
        global $wpdb;

        return $wpdb->prefix . 'draco_changes';
    }

    public static function ensure(): void
    {
        if ((int) get_option(self::OPTION_SCHEMA, 0) >= self::SCHEMA) {
            return;
        }
        global $wpdb;
        require_once ABSPATH . 'wp-admin/includes/upgrade.php';
        $c = $wpdb->get_charset_collate();
        dbDelta('CREATE TABLE ' . self::table() . " (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  ran_at datetime NOT NULL,
  finished_at datetime DEFAULT NULL,
  kind varchar(10) NOT NULL,
  op varchar(10) NOT NULL,
  target varchar(191) NOT NULL,
  detail varchar(255) NOT NULL DEFAULT '',
  version_before varchar(100) NOT NULL DEFAULT '',
  version_after varchar(100) NOT NULL DEFAULT '',
  digest varchar(64) NOT NULL DEFAULT '',
  file_sha varchar(64) NOT NULL DEFAULT '',
  files int(10) unsigned NOT NULL DEFAULT 0,
  user_id bigint(20) unsigned NOT NULL DEFAULT 0,
  user_login varchar(60) NOT NULL DEFAULT '',
  via varchar(12) NOT NULL DEFAULT '',
  confirmed_with varchar(10) NOT NULL DEFAULT '',
  confirmation varchar(16) NOT NULL DEFAULT '',
  state varchar(10) NOT NULL,
  tries int(10) unsigned NOT NULL DEFAULT 0,
  seq bigint(20) unsigned NOT NULL DEFAULT 0,
  seal varchar(64) NOT NULL DEFAULT '',
  PRIMARY KEY  (id),
  KEY target (kind,target),
  KEY state (state),
  KEY seq (seq)
) $c;");
        update_option(self::OPTION_SCHEMA, self::SCHEMA, false);
    }

    // ---- What WordPress tells ----

    /**
     * A package is unpacked and about to replace the folder of the same name: the version there now.
     *
     * @param mixed $source
     * @param mixed $remote
     * @param mixed $upgrader
     * @param mixed $extra
     * @return mixed $source, untouched
     */
    public static function unpacked($source, $remote = '', $upgrader = null, $extra = [])
    {
        // Loaded now: if the package is a new Draco, its files are about to change under this request.
        self::preload();
        class_exists(StepUp::class);
        if (is_string($source)) {
            $folder = basename(untrailingslashit($source));
            self::$before['plugin|' . $folder] = self::version('plugin', $folder);
            self::$before['theme|' . $folder] = self::version('theme', $folder);
        }

        return $source;
    }

    /**
     * One package is in place. Failed ones never get here, or come as an error.
     *
     * @param mixed $response
     * @param mixed $extra  what the upgrader was asked to do
     * @param mixed $result where it put it
     * @return mixed $response, untouched
     */
    public static function installed($response, $extra = [], $result = [])
    {
        if (is_wp_error($response) || $response === false || !is_array($extra) || !is_array($result)) {
            return $response;
        }
        $kind = isset($extra['plugin']) ? 'plugin' : (isset($extra['theme']) ? 'theme' : (string) ($extra['type'] ?? ''));
        $folder = (string) ($result['destination_name'] ?? '');
        if (!in_array($kind, ['plugin', 'theme'], true) || $folder === '') {
            return $response; // translations
        }
        $update = isset($extra['plugin']) || isset($extra['theme']) || ($extra['action'] ?? '') === 'update';
        self::add($kind, $update ? 'update' : 'install', $folder, self::$before[$kind . '|' . $folder] ?? '');

        return $response;
    }

    /** @param mixed $version the new one; the old one is still in memory */
    public static function core($version): void
    {
        self::add('core', 'update', 'wordpress', (string) ($GLOBALS['wp_version'] ?? ''), '', (string) $version);
    }

    /** @param mixed $file */
    public static function pluginActivated($file): void
    {
        $target = self::pluginTarget((string) $file);
        self::add('plugin', 'activate', $target, self::version('plugin', $target), (string) $file);
    }

    /** @param mixed $file */
    public static function pluginDeleting($file): void
    {
        $target = self::pluginTarget((string) $file);
        self::$before['plugin|' . $target] = self::version('plugin', $target);
    }

    /**
     * @param mixed $file
     * @param mixed $deleted
     */
    public static function pluginDeleted($file, $deleted): void
    {
        // Draco's own deletion has just dropped this table: do not bring it back.
        if (!$deleted || (string) $file === plugin_basename(DRACO_INSOMNIS_FILE)) {
            return;
        }
        $target = self::pluginTarget((string) $file);
        self::add('plugin', 'delete', $target, self::$before['plugin|' . $target] ?? '', (string) $file);
    }

    /** @param mixed $slug */
    public static function themeDeleting($slug): void
    {
        self::$before['theme|' . (string) $slug] = self::version('theme', (string) $slug);
    }

    /**
     * @param mixed $slug
     * @param mixed $deleted
     */
    public static function themeDeleted($slug, $deleted): void
    {
        if ($deleted) {
            self::add('theme', 'delete', (string) $slug, self::$before['theme|' . (string) $slug] ?? '');
        }
    }

    /**
     * @param mixed $name
     * @param mixed $theme
     */
    public static function themeActivated($name, $theme): void
    {
        if ($theme instanceof \WP_Theme) {
            $slug = (string) $theme->get_stylesheet();
            self::add('theme', 'activate', $slug, self::version('theme', $slug));
        }
    }

    /**
     * @param mixed $userId
     * @param mixed $role
     * @param mixed $old
     */
    public static function roleSet($userId, $role, $old = []): void
    {
        $old = array_map('strval', (array) $old);
        if (!in_array((string) $role, $old, true)) {
            self::role((int) $userId, (string) $role, $old);
        }
    }

    /**
     * @param mixed $userId
     * @param mixed $role
     */
    public static function roleAdded($userId, $role): void
    {
        $user = get_userdata((int) $userId);
        self::role((int) $userId, (string) $role, $user instanceof \WP_User ? array_diff($user->roles, [(string) $role]) : []);
    }

    /** @param mixed $userId */
    public static function superAdmin($userId): void
    {
        self::role((int) $userId, 'super_admin', []);
    }

    /** @param array<int|string, string> $old */
    private static function role(int $userId, string $role, array $old): void
    {
        $user = get_userdata($userId);
        if (!$user instanceof \WP_User || ($role !== 'super_admin' && !StepUp::privilegedRole($role))) {
            return;
        }
        sort($old);
        $had = implode(',', $old);
        // set_role() tells it twice: add_user_role first, when the old roles are already gone, and then
        // set_user_role, which knows them. One row, with what the second one says.
        $key = 'role|' . $userId . '|' . $role;
        $row = (int) (self::$before[$key] ?? 0);
        if ($row > 0) {
            if ($had !== '') {
                global $wpdb;
                // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Draco's own table
                $wpdb->update(self::table(), ['version_before' => self::cut($had, 100)], ['id' => $row, 'state' => self::PENDING]);
            }

            return;
        }
        self::$before[$key] = (string) self::add('user', 'role', (string) $user->user_login, $had, $role);
    }

    /**
     * The plugin and theme editors have no hook for a saved file, so the file is compared: as it is now
     * and as it is when the request ends. WordPress undoes an edit that breaks the site: no change, no row.
     */
    public static function editorOpen(): void
    {
        global $pagenow;
        self::$editing = null;
        $ajax = wp_doing_ajax() && Input::post('action') === 'edit-theme-plugin-file';
        if (Input::method() !== 'POST' || !($ajax || in_array($pagenow, ['plugin-editor.php', 'theme-editor.php'], true))) {
            return;
        }
        $file = str_replace('\\', '/', Input::post('file'));
        $theme = Input::post('theme');
        if (Input::post('plugin') !== '' && current_user_can('edit_plugins')) {
            $kind = 'plugin';
            $target = self::pluginTarget(Input::post('plugin'));
            $path = WP_PLUGIN_DIR . '/' . $file;
        } elseif ($theme !== '' && current_user_can('edit_themes')) {
            $kind = 'theme';
            $target = $theme;
            $path = self::path('theme', $theme) . '/' . $file;
        } else {
            return;
        }
        $home = (string) realpath(self::path($kind, $target));
        $real = (string) realpath($path);
        if ($home === '' || $real === '' || !is_file($real) || ($real !== $home && !str_starts_with($real, $home . DIRECTORY_SEPARATOR))) {
            return;
        }
        self::$editing = ['path' => $real, 'sha' => (string) hash_file('sha256', $real), 'kind' => $kind, 'target' => $target, 'file' => $file, 'version' => self::version($kind, $target)];
    }

    // ---- The record ----

    /** Opens a row; its id, or 0 when there is none. */
    private static function add(string $kind, string $op, string $target, string $before = '', string $detail = '', string $after = '', string $fileSha = ''): int
    {
        if ($target === '') {
            return 0;
        }
        self::preload();
        global $wpdb;
        self::ensure();
        $user = wp_get_current_user();
        $confirmed = StepUp::confirmation();
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Draco's own table
        $ok = $wpdb->insert(self::table(), [
            'ran_at' => current_time('mysql', true),
            'kind' => $kind,
            'op' => $op,
            'target' => self::cut($target, 191),
            'detail' => self::cut($detail, 255),
            'version_before' => self::cut($before, 100),
            'version_after' => self::cut($after, 100),
            'file_sha' => $fileSha,
            'user_id' => (int) $user->ID,
            'user_login' => self::cut((string) $user->user_login, 60),
            'via' => self::via(),
            'confirmed_with' => self::cut($confirmed['how'] ?? '', 10),
            'confirmation' => self::cut($confirmed['id'] ?? '', 16),
            'state' => self::PENDING,
        ]);
        if ($ok === false) {
            return 0;
        }
        $id = (int) $wpdb->insert_id;
        self::$mine[] = $id;
        // In case this request dies before its end.
        if (!wp_next_scheduled(self::HOOK)) {
            wp_schedule_single_event(time() + 2 * MINUTE_IN_SECONDS, self::HOOK);
        }

        return $id;
    }

    /** How the operation ran. */
    public static function via(): string
    {
        if (defined('WP_CLI') && WP_CLI) {
            return 'cli';
        }
        if (wp_doing_cron()) {
            return 'cron';
        }
        if (did_action('application_password_did_authenticate') > 0) {
            return 'app_password';
        }
        if (defined('REST_REQUEST') && REST_REQUEST) {
            return 'rest';
        }

        return is_admin() ? 'dashboard' : 'web';
    }

    /** The end of the request: the edited file, and the rows this request opened. */
    public static function close(): void
    {
        try {
            self::closeNow();
        } catch (\Throwable) {
            // Draco's own files changed under this request (an update in another one): the rows stay
            // «pending» and the scheduled task completes them.
            if (!wp_next_scheduled(self::HOOK)) {
                wp_schedule_single_event(time() + 2 * MINUTE_IN_SECONDS, self::HOOK);
            }
        }
    }

    /**
     * What completing a row needs, loaded while this request opens it: another request may update Draco,
     * and replace these files, before this one ends.
     */
    private static function preload(): void
    {
        class_exists(Digest::class);
        class_exists(Origin::class);
        class_exists(ThemeFiles::class);
        class_exists(Seal::class);
    }

    private static function closeNow(): void
    {
        $e = self::$editing;
        self::$editing = null;
        if ($e !== null) {
            clearstatcache();
            $sha = is_file($e['path']) ? (string) hash_file('sha256', $e['path']) : '';
            if ($sha !== '' && !hash_equals($e['sha'], $sha)) {
                self::add($e['kind'], 'edit', $e['target'], $e['version'], $e['file'], '', $sha);
            }
        }
        $ids = self::$mine;
        self::$mine = [];
        self::$before = [];
        if ($ids === []) {
            return;
        }
        $deadline = microtime(true) + self::BUDGET;
        foreach ($ids as $id) {
            if (microtime(true) > $deadline || !self::finish($id, $deadline)) {
                return; // the scheduled task completes the rest
            }
        }
        self::unscheduleIfDone();
    }

    /** The scheduled task: rows whose request ended without completing them. */
    public static function later(): void
    {
        self::settle(self::BUDGET_CRON);
    }

    /** Completes what older requests left, for at most this many seconds. */
    public static function settle(float $seconds): void
    {
        global $wpdb;
        self::ensure();
        $deadline = microtime(true) + $seconds;
        // A minute of margin: a younger row may belong to a request that is still working.
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Draco's own table
        $ids = $wpdb->get_col($wpdb->prepare('SELECT id FROM %i WHERE state = %s AND ran_at < %s ORDER BY id LIMIT 200', self::table(), self::PENDING, gmdate('Y-m-d H:i:s', time() - MINUTE_IN_SECONDS)));
        foreach ($ids as $id) {
            if (microtime(true) > $deadline) {
                break;
            }
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Draco's own table
            $wpdb->query($wpdb->prepare('UPDATE %i SET tries = tries + 1 WHERE id = %d', self::table(), (int) $id));
            self::finish((int) $id, $deadline);
        }
        if (self::pending() > 0 && !wp_next_scheduled(self::HOOK)) {
            wp_schedule_single_event(time() + 2 * MINUTE_IN_SECONDS, self::HOOK);
        }
    }

    public static function pending(): int
    {
        global $wpdb;

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Draco's own table
        return (int) $wpdb->get_var($wpdb->prepare('SELECT COUNT(*) FROM %i WHERE state = %s', self::table(), self::PENDING));
    }

    private static function unscheduleIfDone(): void
    {
        if (self::pending() === 0) {
            wp_clear_scheduled_hook(self::HOOK);
        }
    }

    /** Completes one row with what is on the site now, and seals it. False: not yet. */
    private static function finish(int $id, float $deadline): bool
    {
        global $wpdb;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Draco's own table
        $row = $wpdb->get_row($wpdb->prepare('SELECT * FROM %i WHERE id = %d', self::table(), $id), ARRAY_A);
        if (!is_array($row) || $row['state'] !== self::PENDING) {
            return true;
        }
        $done = self::result($row, $deadline);
        if ($done === null) {
            if ((int) $row['tries'] < self::MAX_TRIES) {
                return false;
            }
            $done = ['state' => self::PARTIAL];
        }
        if (!self::lock()) {
            return false;
        }
        try {
            // phpcs:disable WordPress.DB.DirectDatabaseQuery -- Draco's own table
            $done['finished_at'] = current_time('mysql', true);
            if ((int) $wpdb->update(self::table(), $done, ['id' => $id, 'state' => self::PENDING]) !== 1) {
                return true; // another request completed it first
            }
            // Sealed as the database stored it, read back.
            $stored = (array) $wpdb->get_row($wpdb->prepare('SELECT * FROM %i WHERE id = %d', self::table(), $id), ARRAY_A);
            $seq = 1 + (int) $wpdb->get_var($wpdb->prepare('SELECT MAX(seq) FROM %i', self::table()));
            $seal = Seal::next(self::seal(), $stored, Seal::CHANGE_FIELDS);
            $wpdb->update(self::table(), ['seq' => $seq, 'seal' => $seal], ['id' => $id]);
            // phpcs:enable
            update_option(self::OPTION_SEAL, $seal, false);
        } finally {
            delete_option(self::LOCK);
        }

        return true;
    }

    /**
     * What the operation left.
     *
     * @param array<string, mixed> $row
     * @return array<string, int|string>|null null: out of time
     */
    private static function result(array $row, float $deadline): ?array
    {
        $kind = (string) $row['kind'];
        $target = (string) $row['target'];
        if ($kind === 'core' || $kind === 'record' || $row['op'] === 'delete') {
            return ['state' => self::DONE];
        }
        if ($kind === 'user') {
            $roles = self::roles($target);

            return $roles === null ? ['state' => self::GONE] : ['state' => self::DONE, 'version_after' => self::cut($roles, 100), 'digest' => hash('sha256', $roles)];
        }
        $path = self::path($kind, $target);
        clearstatcache();
        if ($path === '' || !file_exists($path)) {
            return ['state' => self::GONE];
        }
        $d = Digest::of($path, $deadline);
        if ($d === null) {
            return null;
        }

        return [
            'state' => $d['complete'] ? self::DONE : self::PARTIAL,
            'version_after' => self::cut(self::version($kind, $target), 100),
            'digest' => $d['complete'] ? $d['digest'] : '',
            'files' => $d['files'],
        ];
    }

    /** An account's roles, or null when there is no such account. */
    private static function roles(string $login): ?string
    {
        $user = get_user_by('login', $login);
        if (!$user instanceof \WP_User) {
            return null;
        }
        $roles = array_map('strval', array_values($user->roles));
        if (is_multisite() && is_super_admin($user->ID)) {
            $roles[] = 'super_admin';
        }
        sort($roles);

        return implode(',', $roles);
    }

    /** The digest of what is there now, to compare with a row's: '' when it proves nothing, null when there was no time. */
    public static function now(string $kind, string $target, float $deadline): ?string
    {
        if ($kind === 'user') {
            $roles = self::roles($target);

            return $roles === null ? '' : hash('sha256', $roles);
        }
        $path = in_array($kind, ['plugin', 'theme'], true) ? self::path($kind, $target) : '';
        clearstatcache();
        if ($path === '' || !file_exists($path)) {
            return '';
        }
        $d = Digest::of($path, $deadline);

        return $d === null ? null : ($d['complete'] ? $d['digest'] : '');
    }

    /** The SHA-256 of one file of a plugin or theme now, or ''. */
    public static function fileNow(string $kind, string $target, string $file): string
    {
        $home = self::path($kind, $target);
        if ($home === '' || $file === '' || validate_file($file) !== 0 || !is_file($home . '/' . $file)) {
            return '';
        }

        return (string) hash_file('sha256', $home . '/' . $file);
    }

    /** The last seal, read past the object cache (another request may have sealed since). */
    public static function seal(): string
    {
        global $wpdb;

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- the freshest value, not a cached one
        return (string) $wpdb->get_var($wpdb->prepare('SELECT option_value FROM %i WHERE option_name = %s', $wpdb->options, self::OPTION_SEAL));
    }

    /** Waits up to 2 seconds. Without the lock nothing is sealed: the row stays for the scheduled task. */
    private static function lock(): bool
    {
        for ($i = 0; $i < 40; $i++) {
            if (add_option(self::LOCK, (string) (time() + 30), '', false)) {
                return true;
            }
            if ((int) get_option(self::LOCK, 0) < time()) {
                delete_option(self::LOCK);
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
    public static function verify(): array
    {
        self::ensure();

        return Seal::verify(self::sealed(), self::seal(), Seal::CHANGE_FIELDS);
    }

    /** @return \Generator<array<string, mixed>> the completed rows in the order they were sealed, a thousand at a time */
    private static function sealed(): \Generator
    {
        global $wpdb;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Draco's own table
        $emptied = array_flip(explode(' ', implode(' ', (array) $wpdb->get_col($wpdb->prepare("SELECT detail FROM %i WHERE kind = 'record' AND op = 'prune' AND seq > 0", self::table())))));
        $after = 0;
        do {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Draco's own table
            $rows = (array) $wpdb->get_results($wpdb->prepare('SELECT * FROM %i WHERE seq > %d ORDER BY seq LIMIT 1000', self::table(), $after), ARRAY_A);
            foreach ($rows as $r) {
                $after = (int) $r['seq'];
                $r['emptied'] = $r['state'] === self::EMPTIED && isset($emptied[$r['id']]);
                yield $r;
            }
        } while (count($rows) === 1000);
    }

    /**
     * Whether one completed row is as it was sealed and the row before it is still there.
     *
     * @param array<string, mixed> $row
     */
    public static function trusted(array $row): bool
    {
        global $wpdb;
        if ((string) $row['seal'] === '' || $row['state'] === self::EMPTIED) {
            return false;
        }
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Draco's own table
        $before = (string) $wpdb->get_var($wpdb->prepare('SELECT seal FROM %i WHERE seq > 0 AND seq < %d ORDER BY seq DESC LIMIT 1', self::table(), (int) $row['seq']));

        return hash_equals(Seal::next($before, $row, Seal::CHANGE_FIELDS), (string) $row['seal']);
    }

    /** @return list<array<string, mixed>> the operations since a moment, newest first */
    public static function since(int $time): array
    {
        global $wpdb;
        self::ensure();

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Draco's own table
        return array_values((array) $wpdb->get_results($wpdb->prepare("SELECT * FROM %i WHERE ran_at >= %s AND kind <> 'record' ORDER BY id DESC LIMIT 5000", self::table(), gmdate('Y-m-d H:i:s', $time)), ARRAY_A));
    }

    /**
     * @param list<int> $ids
     * @return array<int, array<string, mixed>> by id
     */
    public static function rows(array $ids): array
    {
        global $wpdb;
        self::ensure();
        $out = [];
        foreach (array_chunk(array_map('intval', $ids), 500) as $some) {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery,WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare,WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- Draco's own table; one %d per id
            foreach ((array) $wpdb->get_results($wpdb->prepare('SELECT * FROM %i WHERE id IN (' . implode(',', array_fill(0, count($some), '%d')) . ')', self::table(), ...$some), ARRAY_A) as $r) {
                $out[(int) $r['id']] = $r;
            }
        }

        return $out;
    }

    /**
     * Once a week: rows are kept while their target is on the site and for a year after its last one. Then
     * they are emptied, names and all, and a sealed row says which: only their place in the chain is left,
     * so the rest can still be checked.
     *
     * @return int how many were emptied
     */
    public static function prune(): int
    {
        global $wpdb;
        if ((int) get_option(self::OPTION_PRUNED, 0) > time() - WEEK_IN_SECONDS) {
            return 0;
        }
        update_option(self::OPTION_PRUNED, time(), false);
        self::ensure();
        // phpcs:disable WordPress.DB.DirectDatabaseQuery -- Draco's own table
        $old = (array) $wpdb->get_results($wpdb->prepare("SELECT kind, target FROM %i WHERE kind NOT IN ('record', 'core') AND state <> %s GROUP BY kind, target HAVING MAX(ran_at) < %s LIMIT %d", self::table(), self::EMPTIED, gmdate('Y-m-d H:i:s', time() - self::KEEP), self::PRUNE_AT_ONCE), ARRAY_A);
        $ids = [];
        foreach ($old as $o) {
            $kind = (string) $o['kind'];
            $target = (string) $o['target'];
            if ($kind === 'user' ? self::roles($target) !== null : file_exists(self::path($kind, $target))) {
                continue;
            }
            $ids = array_merge($ids, array_map('intval', $wpdb->get_col($wpdb->prepare('SELECT id FROM %i WHERE kind = %s AND target = %s AND seq > 0 AND state <> %s', self::table(), $kind, $target, self::EMPTIED))));
        }
        $done = 0;
        foreach (array_chunk($ids, 15) as $some) {
            $note = self::add('record', 'prune', 'emptied', '', implode(' ', $some));
            if ($note === 0 || !self::finish($note, microtime(true) + self::BUDGET)) {
                break;
            }
            foreach ($some as $id) {
                $done += (int) $wpdb->update(self::table(), ['target' => '', 'detail' => '', 'version_before' => '', 'version_after' => '', 'digest' => '', 'file_sha' => '', 'files' => 0, 'user_id' => 0, 'user_login' => '', 'confirmation' => '', 'state' => self::EMPTIED], ['id' => $id]);
            }
        }
        // phpcs:enable

        return $done;
    }

    /** @return list<array<string, mixed>> the last operations, newest first */
    public static function recent(int $limit = 50): array
    {
        global $wpdb;
        self::ensure();

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Draco's own table
        return array_values((array) $wpdb->get_results($wpdb->prepare('SELECT * FROM %i ORDER BY id DESC LIMIT %d', self::table(), $limit), ARRAY_A));
    }

    // ---- Plugins and themes on disk ----

    /** «akismet/akismet.php» → «akismet»; a single-file plugin is its own file. */
    private static function pluginTarget(string $file): string
    {
        $folder = strstr($file, '/', true);

        return $folder === false ? $file : $folder;
    }

    /** Where a plugin or theme is; '' for a name that could lead anywhere else. */
    private static function path(string $kind, string $target): string
    {
        if ($target === '' || validate_file($target) !== 0) {
            return '';
        }

        return ($kind === 'theme' ? (string) get_theme_root($target) : WP_PLUGIN_DIR) . '/' . $target;
    }

    /** The version its header says, read from the disk and not from WordPress's cache. */
    private static function version(string $kind, string $target): string
    {
        $path = self::path($kind, $target);
        if ($path === '' || !file_exists($path)) {
            return '';
        }
        if ($kind === 'theme') {
            $files = is_file($path . '/style.css') ? [$path . '/style.css'] : [];
        } else {
            $files = is_file($path) ? [$path] : (glob($path . '/*.php') ?: []);
        }
        foreach ($files as $f) {
            $h = get_file_data($f, ['name' => $kind === 'theme' ? 'Theme Name' : 'Plugin Name', 'version' => 'Version']);
            if ($h['name'] !== '') {
                return (string) $h['version'];
            }
        }

        return '';
    }

    private static function cut(string $s, int $max): string
    {
        return function_exists('mb_substr') ? mb_substr($s, 0, $max, 'UTF-8') : substr($s, 0, $max);
    }
}
