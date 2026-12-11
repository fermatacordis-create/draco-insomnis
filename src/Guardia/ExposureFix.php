<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

use DracoInsomnis\Firewall\Versions;
use DracoInsomnis\Firewall\Waf;

defined('ABSPATH') || exit;

/**
 * «Fix» for what the site shows to the web (docs/adr/0005), and its undo.
 *
 * - A file the web server sends (.env, .git, readme.html, a copy): a rule in Guardia's .htaccess
 *   section (Block::applyChecked), kept only if asking again no longer finds it. A plugin's readme.txt
 *   gets one rule for the readme and changelog files of every plugin and theme.
 * - A folder list: «Options -Indexes» in the same section, checked the same way.
 * - User names: «Hide the list of user names», and the firewall in log-only mode when it was off
 *   (that option lives in it). Versions: «Hide versions». The previous values are kept, and come back
 *   with «Undo the fix» or when the fix does not work.
 */
final class ExposureFix
{
    public const OK = 'ok';
    public const STILL = 'still_exposed';
    public const NO_CHECK = 'no_check';
    /** Values of settings before a fix, by item. */
    public const OPTION_PREV = 'draco_guardia_exposure_prev';

    public static function run(int $itemId, string $action, int $userId): string
    {
        $item = Store::item($itemId);
        if ($item === null || (string) $item['kind'] !== Diff::EXPOSURE || !in_array($action, [Remediation::BLOCK, Remediation::UNBLOCK, Remediation::FIX, Remediation::UNFIX], true)
            || !in_array($action, Remediation::allowed(Diff::EXPOSURE, (string) $item['fingerprint'], (string) $item['state'], (string) $item['remediation']), true)) {
            return Quarantine::NOT_ALLOWED;
        }
        if (!Lock::take($itemId)) {
            return Quarantine::BUSY;
        }
        try {
            $check = Exposure::checkOf((string) $item['fingerprint']);
            $key = (string) $item['item_key'];
            $gone = static fn (): bool => self::gone($check, $key);
            $rule = '';
            if ($action === Remediation::BLOCK || ($action === Remediation::FIX && $check === Exposure::LISTING)) {
                // A plugin's readme stands for all of them: one rule covers every plugin's and theme's.
                $rule = $check === Exposure::LISTING ? BlockRules::NO_INDEXES : ($check === Exposure::README && Exposure::pluginReadme($key) ? BlockRules::NO_READMES : $key);
                if (!in_array($rule, [BlockRules::NO_INDEXES, BlockRules::NO_READMES], true) && BlockRules::rule($rule) === null) {
                    return Block::UNSUPPORTED;
                }
                $done = Block::applyChecked(array_values(array_unique(array_merge(Block::pathsNow(), [$rule]))), $gone);
            } elseif ($action === Remediation::UNBLOCK || ($action === Remediation::UNFIX && $check === Exposure::LISTING)) {
                $done = Block::applyChecked(array_values(array_diff(Block::pathsNow(), [(string) $item['block_path']])), null);
            } elseif ($action === Remediation::FIX) {
                $done = self::setting($itemId, $check, $gone);
            } else {
                $done = self::restore($itemId);
            }
            if ($done !== self::OK) {
                return $done;
            }
            if (!Store::remediate($itemId, $action, $userId, 'ok', ['check' => $check], $rule)) {
                return Quarantine::BUSY;
            }

            return self::OK;
        } finally {
            Lock::release($itemId);
        }
    }

    /** True when asking again no longer finds the exposure (a few tries: servers read rules late). */
    private static function gone(string $check, string $key): bool
    {
        $now = ExposureCheck::probe($check, $key);

        return $now === false || $now === '';
    }

    /** Switches on the setting that hides this exposure; puts the old values back if it does not. */
    private static function setting(int $itemId, string $check, callable $gone): string
    {
        $options = $check === Exposure::USERS ? [Waf::OPTION_ENABLED => 'no', Waf::OPTION_HIDE_USERS => 'yes'] : ($check === Exposure::VERSION ? [Versions::OPTION => 'no'] : []);
        if ($options === []) {
            return Quarantine::NOT_ALLOWED;
        }
        $prev = [];
        foreach ($options as $name => $default) {
            $prev[$name] = (string) get_option($name, $default);
            update_option($name, 'yes');
        }
        $kept = (array) get_option(self::OPTION_PREV, []);
        $kept[$itemId] = $prev;
        update_option(self::OPTION_PREV, $kept, false);
        for ($i = 0; $i < 3; $i++) {
            if ($i > 0) {
                sleep(1);
            }
            if ($gone()) {
                return self::OK;
            }
        }
        self::restore($itemId);

        return self::STILL;
    }

    private static function restore(int $itemId): string
    {
        $kept = (array) get_option(self::OPTION_PREV, []);
        foreach ((array) ($kept[$itemId] ?? []) as $name => $value) {
            update_option((string) $name, (string) $value);
        }
        unset($kept[$itemId]);
        update_option(self::OPTION_PREV, $kept, false);

        return self::OK;
    }
}
