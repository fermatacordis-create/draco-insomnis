<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

/**
 * What an administrator may do with a Guardia finding (docs/adr/0002), without WordPress.
 *
 * Detection (Diff) and remediation are separate: an item keeps its detection state (present, missing,
 * reappeared) and has a remediation of its own (none, blocked, quarantined, deleted). Which actions a
 * finding offers depends on its kind: a block only works on a file someone requests over HTTP, so
 * must-use plugins and drop-ins, which PHP loads by itself, can only be quarantined; configuration
 * files are not touched here. docs/adr/0004 adds plugin files, code injected into the database,
 * administrators, active plugins and scheduled tasks, each with the action that undoes it.
 */
final class Remediation
{
    /** Remediation of an item. */
    public const NONE = 'none';
    public const BLOCKED = 'blocked';
    public const QUARANTINED = 'quarantined';
    public const DELETED = 'deleted';
    /** docs/adr/0004: an administrator without rights, a plugin switched off, a task taken off the schedule. */
    public const REVOKED = 'revoked';
    public const DEACTIVATED = 'deactivated';
    public const UNSCHEDULED = 'unscheduled';
    /** docs/adr/0005: an exposure fixed by a setting or a server rule. */
    public const FIXED = 'fixed';
    /** docs/adr/0006: a finding the owner knows is legitimate; it no longer counts in the score. */
    public const ACCEPTED = 'accepted';

    /** Actions. Each one is also the observation event and the log entry «guardia:<action>». */
    public const BLOCK = 'block';
    public const UNBLOCK = 'unblock';
    public const QUARANTINE = 'quarantine';
    /** Not «restore»: that is already Diff::RESTORE, a restored backup. */
    public const RESTORE = 'restore_file';
    public const REPLACE_CORE = 'replace_core';
    public const DELETE = 'delete';
    /** docs/adr/0004. Names fit the observations' event column (12 characters). */
    public const REPLACE_PLUGIN = 'replace_file';
    public const CLEAN_DB = 'clean_db';
    public const REVOKE_ADMIN = 'revoke_admin';
    public const RESTORE_ADMIN = 'restore_role';
    public const DEACTIVATE_PLUGIN = 'deactivate';
    public const ACTIVATE_PLUGIN = 'activate';
    public const UNSCHEDULE = 'unschedule';
    public const RESCHEDULE = 'reschedule';
    /** docs/adr/0005. */
    public const FIX = 'fix';
    public const UNFIX = 'unfix';
    /** docs/adr/0006. */
    public const ACCEPT = 'accept';
    public const UNACCEPT = 'unaccept';

    public const ACTIONS = [
        self::BLOCK, self::UNBLOCK, self::QUARANTINE, self::RESTORE, self::REPLACE_CORE, self::DELETE,
        self::REPLACE_PLUGIN, self::CLEAN_DB, self::REVOKE_ADMIN, self::RESTORE_ADMIN, self::DEACTIVATE_PLUGIN, self::ACTIVATE_PLUGIN, self::UNSCHEDULE, self::RESCHEDULE,
        self::FIX, self::UNFIX, self::ACCEPT, self::UNACCEPT,
    ];

    /** Actions that take the item away (the next scan must not call it «gone»), and those that bring it back. */
    private const TAKE_AWAY = [self::QUARANTINE, self::REPLACE_CORE, self::REPLACE_PLUGIN, self::CLEAN_DB, self::REVOKE_ADMIN, self::DEACTIVATE_PLUGIN, self::UNSCHEDULE];
    private const BRING_BACK = [self::RESTORE, self::RESTORE_ADMIN, self::ACTIVATE_PLUGIN, self::RESCHEDULE];

    /** From which remediation each action starts, and where it leaves the item. */
    private const MOVES = [
        self::BLOCK => [[self::NONE], self::BLOCKED],
        self::UNBLOCK => [[self::BLOCKED], self::NONE],
        self::QUARANTINE => [[self::NONE, self::BLOCKED], self::QUARANTINED],
        // The modified core file is kept like a quarantined one before the official copy replaces it.
        self::REPLACE_CORE => [[self::NONE], self::QUARANTINED],
        self::RESTORE => [[self::QUARANTINED], self::NONE],
        self::DELETE => [[self::QUARANTINED], self::DELETED],
        // docs/adr/0004: a plugin file and a database value are kept in quarantine the same way.
        self::REPLACE_PLUGIN => [[self::NONE], self::QUARANTINED],
        self::CLEAN_DB => [[self::NONE], self::QUARANTINED],
        self::REVOKE_ADMIN => [[self::NONE], self::REVOKED],
        self::RESTORE_ADMIN => [[self::REVOKED], self::NONE],
        self::DEACTIVATE_PLUGIN => [[self::NONE], self::DEACTIVATED],
        self::ACTIVATE_PLUGIN => [[self::DEACTIVATED], self::NONE],
        self::UNSCHEDULE => [[self::NONE], self::UNSCHEDULED],
        self::RESCHEDULE => [[self::UNSCHEDULED], self::NONE],
        self::FIX => [[self::NONE], self::FIXED],
        self::UNFIX => [[self::FIXED], self::NONE],
        self::ACCEPT => [[self::NONE], self::ACCEPTED],
        self::UNACCEPT => [[self::ACCEPTED], self::NONE],
    ];

    /** What each family of finding offers, in the order the buttons are shown. */
    private const OFFERED = [
        'served' => [self::BLOCK, self::UNBLOCK, self::QUARANTINE, self::RESTORE, self::DELETE],
        'loaded' => [self::QUARANTINE, self::RESTORE, self::DELETE],
        'core_modified' => [self::REPLACE_CORE, self::RESTORE, self::DELETE],
        'plugin_modified' => [self::REPLACE_PLUGIN, self::RESTORE, self::DELETE],
        // docs/adr/0011: a modified file of a wordpress.org theme is replaced like a plugin's; what the
        // pages send a visitor can only be accepted (it is fixed where it comes from).
        'theme_modified' => [self::REPLACE_PLUGIN, self::RESTORE, self::DELETE],
        'page' => [],
        'db' => [self::CLEAN_DB, self::RESTORE, self::DELETE],
        'account' => [self::REVOKE_ADMIN, self::RESTORE_ADMIN],
        'plugin' => [self::DEACTIVATE_PLUGIN, self::ACTIVATE_PLUGIN],
        'task' => [self::UNSCHEDULE, self::RESCHEDULE],
        // docs/adr/0005: a file the web server sends (.env, .git, readme.html) is blocked; a copy can
        // also leave the web root; a folder list, user names and versions are fixed by a setting.
        'exposed_file' => [self::BLOCK, self::UNBLOCK],
        'exposed_copy' => [self::BLOCK, self::UNBLOCK, self::QUARANTINE, self::RESTORE, self::DELETE],
        'exposed_setting' => [self::FIX, self::UNFIX],
    ];

    /** What can still be done with an item that is gone, by its remediation. */
    private const LEFT_WHEN_GONE = [
        self::QUARANTINED => [self::RESTORE, self::DELETE],
        self::BLOCKED => [self::UNBLOCK],
        self::REVOKED => [self::RESTORE_ADMIN],
        self::DEACTIVATED => [self::ACTIVATE_PLUGIN],
        self::UNSCHEDULED => [self::RESCHEDULE],
        self::FIXED => [self::UNFIX],
    ];

    /**
     * The actions a finding offers now.
     *
     * @param string $fp the item's fingerprint: for core files «modified:<md5>» or «extra»
     * @return list<string>
     */
    public static function allowed(string $kind, string $fp, string $state, string $remediation): array
    {
        $family = self::family($kind, $fp);
        if ($family === '') {
            return [];
        }
        $remediation = self::normalise($remediation);
        $offered = self::OFFERED[$family];
        // An item that is gone: what is in Draco's quarantine can come back or go for good, the line of
        // a block stays in .htaccess until it is lifted, and what Draco switched off can be switched on
        // again; otherwise nothing is left to act on.
        if ($state === Diff::MISSING) {
            return array_values(array_intersect(self::LEFT_WHEN_GONE[$remediation] ?? [], $offered));
        }

        return array_values(array_filter($offered, static fn (string $a): bool => in_array($remediation, self::MOVES[$a][0], true)));
    }

    /**
     * «This is expected» and its undo (docs/adr/0006): any Guardia finding that is still there and that
     * nobody acted on, except an exposure (which has «Fix»). Kept apart from allowed(): it does not
     * change what each kind of finding offers.
     *
     * @return list<string>
     */
    public static function acceptance(string $kind, string $fp, string $state, string $remediation): array
    {
        if ($kind === Diff::EXPOSURE || self::family($kind, $fp) === '' || $state === Diff::MISSING) {
            return [];
        }
        $r = self::normalise($remediation);

        return $r === self::NONE ? [self::ACCEPT] : ($r === self::ACCEPTED ? [self::UNACCEPT] : []);
    }

    /** Where an action leaves the item's remediation, or null when it cannot start from $from. */
    public static function after(string $from, string $action): ?string
    {
        if (!isset(self::MOVES[$action]) || !in_array(self::normalise($from), self::MOVES[$action][0], true)) {
            return null;
        }

        return self::MOVES[$action][1];
    }

    /**
     * The detection state after an action. Taking a file away records it as missing, so if it shows up
     * again the next scan reports a reappearance (the persistence signal of ADR 0001); putting it back
     * from quarantine makes it present again, so that scan reports nothing.
     */
    public static function stateAfter(string $state, string $action, string $kind = ''): string
    {
        // An exposure that is blocked or fixed is no longer seen from outside: the next scan must not
        // call it «gone», and if it shows again that is a reappearance (docs/adr/0005).
        if ($kind === Diff::EXPOSURE && in_array($action, [self::BLOCK, self::FIX], true)) {
            return Diff::MISSING;
        }
        if ($kind === Diff::EXPOSURE && in_array($action, [self::UNBLOCK, self::UNFIX], true)) {
            return Diff::PRESENT;
        }
        if (in_array($action, self::TAKE_AWAY, true)) {
            return Diff::MISSING;
        }

        return in_array($action, self::BRING_BACK, true) ? Diff::PRESENT : $state;
    }

    /**
     * The remediation an item keeps after a scan event. A file that comes back after being
     * quarantined or deleted is a new copy someone put there: it starts again with none, so it can be
     * blocked or quarantined in turn (the quarantined copy stays in the quarantine). The same for an
     * administrator promoted again, a plugin switched on again or a task scheduled again by other means
     * (docs/adr/0004). A block stays: its line is still in .htaccess and still covers the new copy.
     */
    public static function afterScan(string $remediation, string $event, string $kind = ''): string
    {
        $remediation = self::normalise($remediation);
        // Something accepted that changes or comes back is a finding again (docs/adr/0006).
        if ($remediation === self::ACCEPTED && in_array($event, [Diff::CHANGED, Diff::BACK], true)) {
            return self::NONE;
        }
        // An exposure seen again means its block or fix no longer works: it can be fixed again.
        $undone = $kind === Diff::EXPOSURE ? [self::BLOCKED, self::FIXED, self::QUARANTINED, self::DELETED] : [self::QUARANTINED, self::DELETED, self::REVOKED, self::DEACTIVATED, self::UNSCHEDULED];

        return $event === Diff::BACK && in_array($remediation, $undone, true) ? self::NONE : $remediation;
    }

    public static function logEvent(string $action): string
    {
        return 'guardia:' . $action;
    }

    public static function isAction(string $event): bool
    {
        return in_array($event, self::ACTIONS, true);
    }

    public static function normalise(string $remediation): string
    {
        return in_array($remediation, [self::BLOCKED, self::QUARANTINED, self::DELETED, self::REVOKED, self::DEACTIVATED, self::UNSCHEDULED, self::FIXED, self::ACCEPTED], true) ? $remediation : self::NONE;
    }

    /** True when the action keeps something in Guardia's quarantine (a file, or a database value). */
    public static function keepsCopy(string $action): bool
    {
        return in_array($action, [self::QUARANTINE, self::REPLACE_CORE, self::REPLACE_PLUGIN, self::CLEAN_DB], true);
    }

    /**
     * served:          a file someone can request (PHP in uploads, a PHP file that is not part of WordPress
     *                  or of the plugin whose folder it is in);
     * loaded:          a file PHP loads on its own (must-use plugin, drop-in);
     * core_modified:   a WordPress core file whose content differs from the release;
     * plugin_modified: a file of a wordpress.org plugin whose content differs from the release (docs/adr/0004);
     * db:              code injected into a post or a widget (docs/adr/0004);
     * account, plugin, task: an administrator, an active plugin, a scheduled task without code (docs/adr/0004);
     * '':              nothing to do here (configuration files, the site's address).
     */
    private static function family(string $kind, string $fp): string
    {
        if ($kind === Diff::UPLOAD_PHP) {
            return 'served';
        }
        if ($kind === Diff::CORE) {
            return str_starts_with($fp, 'modified:') ? 'core_modified' : 'served';
        }
        if ($kind === Diff::PLUGIN_FILE) {
            return str_starts_with($fp, 'modified:') ? 'plugin_modified' : 'served';
        }
        if ($kind === Diff::THEME_FILE) {
            return str_starts_with($fp, 'modified:') ? 'theme_modified' : 'served';
        }
        if ($kind === Diff::PAGE) {
            return 'page';
        }
        if ($kind === Diff::DB) {
            // The site's address options are reported only: Draco never rewrites them. A value with only
            // ClickFix marks has no fragment to take out (docs/adr/0011): it can only be accepted.
            return str_starts_with($fp, 'address:') ? '' : (str_starts_with($fp, DbClean::MARKS) ? 'page' : 'db');
        }
        if ($kind === Diff::EXPOSURE) {
            $check = Exposure::checkOf($fp);
            if ($check === Exposure::BACKUP) {
                return 'exposed_copy';
            }

            return in_array($check, [Exposure::ENV, Exposure::GIT, Exposure::README], true) ? 'exposed_file' : ($check !== '' ? 'exposed_setting' : '');
        }
        $other = [Diff::ADMIN => 'account', Diff::PLUGIN => 'plugin', Diff::CRON => 'task'];
        if (isset($other[$kind])) {
            return $other[$kind];
        }

        // A folder inside mu-plugins is not loaded by itself (only a loader file can pull it in): that file is the one to act on.
        if ($kind === Diff::MU_PLUGIN && $fp === 'folder') {
            return '';
        }

        return in_array($kind, [Diff::MU_PLUGIN, Diff::DROPIN], true) ? 'loaded' : '';
    }
}
