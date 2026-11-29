<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

defined('ABSPATH') || exit;

/**
 * What Guardia can switch off and on again (docs/adr/0004): an administrator's rights, an active
 * plugin, a scheduled task without code. Each action keeps what its undo needs, and nothing is deleted.
 *
 * - Remove administrator rights: the account keeps its posts and its login but loses every role; its
 *   sessions are closed; its roles are kept in its user meta. Not for your own account, not for the last
 *   administrator, not on multisite (super admins are not roles).
 * - Deactivate a plugin without running its deactivation code. Not Draco, nor the plugin that carries it.
 * - Unschedule a task: every event of the hook (time, recurrence, arguments) is kept, then removed.
 */
final class Switches
{
    /** User meta with the roles an account had before Guardia removed them. */
    public const META_ROLES = '_draco_revoked_roles';
    /** Option with the events of unscheduled tasks, by item. */
    public const OPTION_CRON = 'draco_guardia_cron_kept';

    public const OK = 'ok';
    public const OWN = 'own_account';
    public const LAST = 'last_admin';
    public const MULTISITE = 'multisite';
    public const PROTECTED = 'protected';
    public const FAILED = 'failed';

    public const ACTIONS = [
        Remediation::REVOKE_ADMIN, Remediation::RESTORE_ADMIN, Remediation::DEACTIVATE_PLUGIN, Remediation::ACTIVATE_PLUGIN, Remediation::UNSCHEDULE, Remediation::RESCHEDULE,
    ];

    public static function run(int $itemId, string $action, int $userId): string
    {
        $item = Store::item($itemId);
        if ($item === null || !in_array($action, self::ACTIONS, true) || !in_array($action, Remediation::allowed((string) $item['kind'], (string) $item['fingerprint'], (string) $item['state'], (string) $item['remediation']), true)) {
            return Quarantine::NOT_ALLOWED;
        }
        if (!Lock::take($itemId)) {
            return Quarantine::BUSY;
        }
        try {
            $key = (string) $item['item_key'];
            $fields = [];
            $undo = null;
            switch ($action) {
                case Remediation::REVOKE_ADMIN:
                    $done = self::revoke($key, $userId, $undo);
                    break;
                case Remediation::RESTORE_ADMIN:
                    $done = self::giveBack($key);
                    break;
                case Remediation::DEACTIVATE_PLUGIN:
                    $done = self::deactivate($key, $undo);
                    break;
                case Remediation::ACTIVATE_PLUGIN:
                    $done = self::activate($key);
                    break;
                case Remediation::UNSCHEDULE:
                    $done = self::unschedule($itemId, $key, $fields, $undo);
                    break;
                default:
                    $done = self::reschedule($itemId, $key, $fields);
            }
            if ($done !== self::OK) {
                return $done;
            }
            if (!Store::remediate($itemId, $action, $userId, 'ok', $fields)) {
                // Someone else acted on it in between: what this request changed goes back.
                if ($undo !== null) {
                    $undo();
                }

                return Quarantine::BUSY;
            }

            return self::OK;
        } finally {
            Lock::release($itemId);
        }
    }

    /** Whether this administrator could remove $login's rights (the screen hides the button otherwise). */
    public static function canRevoke(string $login, int $userId): string
    {
        if (is_multisite()) {
            return self::MULTISITE;
        }
        $user = get_user_by('login', $login);
        if (!$user instanceof \WP_User) {
            return Quarantine::MISSING;
        }
        if ((int) $user->ID === $userId) {
            return self::OWN;
        }
        $others = get_users(['role' => 'administrator', 'fields' => 'ID', 'exclude' => [(int) $user->ID], 'number' => 1]);

        return $others === [] ? self::LAST : self::OK;
    }

    /** Whether a plugin may be deactivated from Guardia: not Draco, nor the plugin Draco lives in. */
    public static function protectedPlugin(string $file): bool
    {
        $folder = wp_normalize_path(WP_PLUGIN_DIR . '/' . dirname($file));
        $draco = wp_normalize_path((string) (defined('DRACO_INSOMNIS_DIR') ? DRACO_INSOMNIS_DIR : dirname(__DIR__, 2) . '/'));

        return $file === plugin_basename((string) (defined('DRACO_INSOMNIS_FILE') ? DRACO_INSOMNIS_FILE : ''))
            || (dirname($file) !== '.' && str_starts_with(trailingslashit($draco), trailingslashit($folder)));
    }

    /** @param (callable(): void)|null $undo */
    private static function revoke(string $login, int $userId, ?callable &$undo): string
    {
        $can = self::canRevoke($login, $userId);
        if ($can !== self::OK) {
            return $can;
        }
        $user = get_user_by('login', $login);
        $roles = array_values((array) $user->roles);
        update_user_meta((int) $user->ID, self::META_ROLES, $roles);
        $user->set_role('');
        \WP_Session_Tokens::get_instance((int) $user->ID)->destroy_all();
        $undo = static function () use ($login): void {
            self::giveBack($login);
        };

        return self::OK;
    }

    private static function giveBack(string $login): string
    {
        $user = get_user_by('login', $login);
        if (!$user instanceof \WP_User) {
            return Quarantine::MISSING;
        }
        $roles = array_values(array_filter(array_map('strval', (array) get_user_meta((int) $user->ID, self::META_ROLES, true)), static fn (string $r): bool => get_role($r) !== null));
        if ($roles === []) {
            $roles = ['administrator'];
        }
        foreach ($roles as $role) {
            $user->add_role($role);
        }
        delete_user_meta((int) $user->ID, self::META_ROLES);

        return self::OK;
    }

    /** @param (callable(): void)|null $undo */
    private static function deactivate(string $file, ?callable &$undo): string
    {
        if (!function_exists('is_plugin_active')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }
        if (self::protectedPlugin($file)) {
            return self::PROTECTED;
        }
        if (is_multisite() && is_plugin_active_for_network($file)) {
            return self::MULTISITE;
        }
        if (!is_plugin_active($file)) {
            return Quarantine::MISSING;
        }
        // Silent: the plugin's own deactivation code does not run (it may be the intruder's).
        deactivate_plugins($file, true);
        $undo = static function () use ($file): void {
            self::activate($file);
        };

        return is_plugin_active($file) ? self::FAILED : self::OK;
    }

    private static function activate(string $file): string
    {
        if (!function_exists('activate_plugin')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }
        if (validate_file($file) !== 0 || !is_file(WP_PLUGIN_DIR . '/' . $file)) {
            return Quarantine::MISSING;
        }
        $res = activate_plugin($file);

        return is_wp_error($res) ? self::FAILED : self::OK;
    }

    /**
     * @param array<string, scalar> $fields
     * @param (callable(): void)|null $undo
     */
    private static function unschedule(int $itemId, string $hook, array &$fields, ?callable &$undo): string
    {
        $events = [];
        foreach ((array) _get_cron_array() as $ts => $hooks) {
            foreach ((array) ($hooks[$hook] ?? []) as $ev) {
                $events[] = ['ts' => (int) $ts, 'schedule' => (string) ($ev['schedule'] ?? ''), 'args' => (array) ($ev['args'] ?? [])];
            }
        }
        if ($events === []) {
            return Quarantine::MISSING;
        }
        $kept = (array) get_option(self::OPTION_CRON, []);
        $kept[$itemId] = ['hook' => $hook, 'events' => $events];
        update_option(self::OPTION_CRON, $kept, false);
        if (wp_unschedule_hook($hook) === false) {
            return self::FAILED;
        }
        $fields['events'] = count($events);
        $undo = static function () use ($itemId, $hook): void {
            $f = [];
            self::reschedule($itemId, $hook, $f);
        };

        return self::OK;
    }

    /** @param array<string, scalar> $fields */
    private static function reschedule(int $itemId, string $hook, array &$fields): string
    {
        $kept = (array) get_option(self::OPTION_CRON, []);
        $row = $kept[$itemId] ?? null;
        if (!is_array($row) || ($row['hook'] ?? '') !== $hook) {
            return Quarantine::MISSING;
        }
        $schedules = wp_get_schedules();
        $n = 0;
        foreach ((array) $row['events'] as $ev) {
            $ts = max((int) $ev['ts'], time() + MINUTE_IN_SECONDS);
            $args = (array) $ev['args'];
            $ok = $ev['schedule'] !== '' && isset($schedules[$ev['schedule']])
                ? wp_schedule_event($ts, (string) $ev['schedule'], $hook, $args)
                : wp_schedule_single_event($ts, $hook, $args);
            $n += $ok === true ? 1 : 0;
        }
        unset($kept[$itemId]);
        update_option(self::OPTION_CRON, $kept, false);
        $fields['events'] = $n;

        return self::OK;
    }
}
