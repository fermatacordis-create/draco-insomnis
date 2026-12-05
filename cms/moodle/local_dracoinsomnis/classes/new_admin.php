<?php
// This file is part of Draco Insomnis for Moodle - https://github.com/fermatacordis-create/draco-insomnis
//
// Draco Insomnis is free software: you can redistribute it and/or modify it under the terms of the GNU
// General Public License as published by the Free Software Foundation, either version 2 of the License,
// or (at your option) any later version.

/**
 * A new site administrator, at once.
 *
 * @package    local_dracoinsomnis
 * @copyright  2026 Notorius Vision
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v2 or later
 */

namespace local_dracoinsomnis;

use DracoInsomnis\Core\AdminWatch;

defined('MOODLE_INTERNAL') || die();

require_once(__DIR__ . '/../engine/autoload.php');

/**
 * An e-mail to the main administrator as soon as an account becomes a site administrator: when the
 * list changes through Moodle (Site administration > Users > Site administrators), on the next request
 * when it changed any other way, and in the daily task, which reads the database itself. On by default.
 */
final class new_admin {

    /**
     * Whether the e-mail is on (a site that never saved the setting has it on).
     *
     * @return bool
     */
    public static function enabled(): bool {
        return get_config('local_dracoinsomnis', 'admin_alert') !== '0';
    }

    /**
     * Site administrators now, read from the database (not from the config cache).
     *
     * @return array<int, array{name: string, email: string}>
     */
    public static function admins(): array {
        global $DB;
        $raw = (string) $DB->get_field('config', 'value', ['name' => 'siteadmins']);
        $ids = array_values(array_filter(array_map('intval', explode(',', $raw)), static fn (int $id): bool => $id > 0));
        $out = [];
        if ($ids === []) {
            return $out;
        }
        foreach ($DB->get_records_list('user', 'id', $ids, '', 'id, username, email') as $user) {
            $out[(int) $user->id] = ['name' => (string) $user->username, 'email' => (string) $user->email];
        }
        foreach ($ids as $id) {
            $out[$id] ??= ['name' => '#' . $id, 'email' => ''];
        }
        return $out;
    }

    /**
     * On every request: two values already in memory, compared; the database only when they differ.
     */
    public static function compare(): void {
        global $CFG;
        $now = array_filter(array_map('intval', explode(',', (string) ($CFG->siteadmins ?? ''))));
        $kept = get_config('local_dracoinsomnis', 'knownadmins');
        if (is_string($kept) && !AdminWatch::changed($kept, $now)) {
            return;
        }
        self::check(true);
    }

    /**
     * The list changed through Moodle: who did it is known.
     *
     * @param \core\event\config_log_created $event
     */
    public static function observe(\core\event\config_log_created $event): void {
        $other = $event->other ?? [];
        // The Site administrators screen logs it as plugin «core» (admin/roles/admins.php).
        if (($other['name'] ?? '') === 'siteadmins' && in_array((string) ($other['plugin'] ?? ''), ['', 'core'], true)) {
            self::check(false);
        }
    }

    /**
     * Compares the administrators now with the list kept; tells about each new one.
     *
     * @param bool $timer found by a check, not at the moment Moodle changed the list
     */
    public static function check(bool $timer): void {
        try {
            $admins = self::admins();
            $kept = get_config('local_dracoinsomnis', 'knownadmins');
            $kept = is_string($kept) ? $kept : null;
            $new = AdminWatch::added($kept, array_keys($admins));
            if (AdminWatch::changed($kept, array_keys($admins))) {
                set_config('knownadmins', AdminWatch::encode(array_keys($admins)), 'local_dracoinsomnis');
            }
            if (!self::enabled()) {
                return;
            }
            foreach ($new as $id) {
                self::tell($admins[$id], $timer);
            }
        } catch (\Throwable $e) {
            unset($e); // Never breaks the request it runs in.
        }
    }

    /**
     * The event row and the e-mail.
     *
     * @param array{name: string, email: string} $admin
     * @param bool $timer
     */
    private static function tell(array $admin, bool $timer): void {
        global $USER, $SITE;
        $cli = defined('CLI_SCRIPT') && CLI_SCRIPT;
        $actor = '';
        if (!$timer && !$cli && isloggedin() && !isguestuser()) {
            $actor = $USER->username . ' (' . $USER->email . ')';
        }
        $by = AdminWatch::by($actor, $cli, $timer);
        $host = moodle_host::get();
        $request = moodle_host::request();
        $ip = $cli || $timer ? '' : $request->via($host);
        (new store())->log($ip !== '' ? $ip : '0.0.0.0', $cli || $timer ? '0.0.0.0' : $request->remote(), 'admin:new',
            ['score' => 0, 'verdict' => 'human', 'reasons' => ['admin']], '',
            ['user' => $admin['name'], 'email' => $admin['email'], 'by' => $by, 'actor' => $actor]);
        if (store::bump('admin_new_mail_' . gmdate('Ymd'), 86400) > AdminWatch::PER_DAY) {
            return;
        }
        $who = get_string('adminnew_by' . $by, 'local_dracoinsomnis', $actor);
        $site = format_string($SITE->fullname ?? '');
        $lines = [
            get_string('adminnew_intro', 'local_dracoinsomnis',
                (object) ['user' => $admin['name'], 'email' => $admin['email'], 'site' => $site, 'by' => $who]),
            '',
            get_string('adminnew_when', 'local_dracoinsomnis', gmdate('Y-m-d H:i:s')),
        ];
        if ($ip !== '') {
            $lines[] = get_string('adminnew_from', 'local_dracoinsomnis', $ip);
        }
        $lines[] = '';
        $lines[] = get_string('adminnew_tail', 'local_dracoinsomnis');
        moodle_host::mail('[' . $site . '] ' . get_string('adminnew_title', 'local_dracoinsomnis'), implode("\n", $lines), 'admin');
    }
}
