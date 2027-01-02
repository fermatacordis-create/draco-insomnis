<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

use DracoInsomnis\Admin\Brand;
use DracoInsomnis\Input;
use DracoInsomnis\Login\StepUp;

defined('ABSPATH') || exit;

/** «Integrity»: take the baseline, review it once, then see only what is new, changes or comes back. */
final class Admin
{
    public const SLUG = 'draco-insomnis-integrity';
    private const ACTION = 'draco_guardia_admin';
    /** Rows of the baseline shown at most (a hacked uploads folder can hold thousands). */
    private const BASELINE_ROWS = 500;
    /** Several findings at once: at most this many per press, and this many seconds. */
    private const BULK_MAX = 200;
    private const BULK_SECONDS = 20;
    /** Findings read to count and filter by origin, and rows shown. */
    private const FINDINGS_READ = 500;
    private const FINDINGS_SHOWN = 100;
    /**
     * What can be done to several at once, as in WordPress' own lists: every action a row offers that
     * needs no e-mail code and no choice per item. Each one keeps the checks of its own button.
     * Deleting for good is left out (it needs the downloaded copy and a code, one file at a time), and
     * removing administrator rights when another administrator has to approve it.
     */
    private const BULK_ACTIONS = [
        Remediation::ACCEPT,
        Remediation::UNACCEPT,
        Remediation::BLOCK,
        Remediation::UNBLOCK,
        Remediation::QUARANTINE,
        Remediation::REPLACE_PLUGIN,
        Remediation::REPLACE_CORE,
        Remediation::CLEAN_DB,
        Remediation::FIX,
        Remediation::UNFIX,
        Remediation::DEACTIVATE_PLUGIN,
        Remediation::ACTIVATE_PLUGIN,
        Remediation::UNSCHEDULE,
        Remediation::RESCHEDULE,
        Remediation::REVOKE_ADMIN,
        Remediation::RESTORE_ADMIN,
    ];
    /** «It was me» (docs/adr/0024): not an action on the item, it opens the confirmation with the list. */
    private const MINE = 'mine';
    /** The plugin shield's modes, as the bar of its table offers them; 'auto' goes back to the automatic one. */
    private const SHIELD_MODES = ['auto', 'block', 'log', 'off'];

    public static function register(): void
    {
        add_action('admin_menu', [self::class, 'menu'], 11);
        add_action('admin_post_' . self::ACTION, [self::class, 'save']);
        Scanner::register();
        Package::register();
        Advisories\Advisories::register();
        AdminAlert::register(); // docs/adr/0011: a new administrator is e-mailed at once
        ThirdParties::register(); // docs/adr/0012: the report-only content policy and its reports
        UploadsGuard::register(); // no PHP in the media folder runs from the web (5-dic-2026)
        UploadsWatch::register(); // a new PHP file there starts a scan within the hour (13-dic-2026)
        PqcCheck::register(); // docs/adr/0015: quantum readiness, read only, once a day
    }

    public static function menu(): void
    {
        if (Brand::nestedParent() !== '') {
            return; // Brand::menuNested() registers it inside the host plugin's menu.
        }
        $title = __('Vigía', 'draco-insomnis');
        add_submenu_page(Brand::PARENT, $title, $title, 'manage_options', self::SLUG, [self::class, 'render']);
    }

    /** The tab's light: off before the first scan, amber until the baseline is reviewed. */
    public static function state(): string
    {
        if (Scanner::last() === null) {
            return 'off';
        }

        return get_option(Store::OPTION_REVIEWED, '') !== '' ? 'on' : 'log';
    }

    public static function save(): void
    {
        if (!current_user_can('manage_options')) {
            wp_die(esc_html__('You are not allowed to do this.', 'draco-insomnis'), 403);
        }
        check_admin_referer(self::ACTION);
        $do = sanitize_key((string) ($_POST['do'] ?? ''));
        $result = 'ok';
        if ($do === 'scan') {
            $result = Scanner::run() === null ? 'busy' : 'scanned';
        } elseif ($do === 'settings') {
            // The four switches of the Scan card under one «Save». Each keeps its own rule: automatic block
            // asks for the e-mail code, switching off «another administrator» waits for one. Only what
            // changed acts; when both of those answer, both notices are shown (result, then extra).
            update_option(Alerts::OPTION, empty($_POST['alerts']) ? 'no' : 'yes', false);
            update_option(Scanner::OPTION_AUTO, empty($_POST['auto']) ? 'no' : 'yes', false);
            Scanner::schedule();
            $codes = array_values(array_filter([self::saveUploadsPhp(), self::saveAutoBlock(), self::saveTwoAdmins()], static fn (string $r): bool => $r !== 'ok'));
            $result = $codes[0] ?? 'ok';
            $extra = $codes[1] ?? '';
        } elseif ($do === 'advisories') {
            $on = !empty($_POST['advisories']);
            $src = sanitize_key((string) ($_POST['advisories_source'] ?? ''));
            if (in_array($src, Advisories\Advisories::sources(), true)) {
                update_option(Advisories\Advisories::OPTION_SOURCE, $src, false);
            }
            update_option(Advisories\Advisories::OPTION_ENABLED, $on ? 'yes' : 'no', false);
            if ($on) {
                Advisories\Advisories::schedule();
                Advisories\Advisories::run();
            } else {
                Advisories\Advisories::forget();
            }
            $result = 'advisories';
        } elseif ($do === 'vpatch') {
            update_option(\DracoInsomnis\Firewall\PluginShield::OPTION_ENABLED, empty($_POST['vpatch']) ? 'no' : 'yes', false);
            \DracoInsomnis\Firewall\PluginShield::rebuild();
            $result = 'vpatch';
        } elseif ($do === 'vpatch_mode') {
            $result = \DracoInsomnis\Firewall\PluginShield::setMode(sanitize_key((string) ($_POST['plugin'] ?? '')), sanitize_key((string) ($_POST['mode'] ?? ''))) ? 'vpatch' : 'vpatch_no';
        } elseif ($do === 'advisories_now' && Advisories\Advisories::enabled()) {
            Advisories\Advisories::run();
            $result = 'advisories';
        } elseif ($do === 'csp') {
            update_option(ThirdParties::OPTION_CSP, empty($_POST['csp']) ? 'no' : 'yes', true);
            $result = 'csp';
        } elseif ($do === 'pqc_now') {
            PqcCheck::run();
            $result = 'pqc';
        } elseif ($do === 'trust_theme' || $do === 'untrust_theme') {
            // docs/adr/0012: a theme that is not on wordpress.org, said to be the site's own.
            Store::ensure();
            $slug = (string) preg_replace('/[^A-Za-z0-9._-]/', '', (string) wp_unslash($_POST['theme'] ?? '')); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- reduced to a theme folder name
            if ($do === 'trust_theme') {
                $n = TrustedThemes::trust($slug, get_current_user_id());
                $result = $n === null ? 't_no' : 't_trusted_' . $n;
            } else {
                $result = TrustedThemes::untrust($slug) ? 't_untrusted' : 't_no';
            }
        } elseif ($do === self::MINE) {
            self::toMine([absint($_POST['item'] ?? 0)]);
        } elseif ($do === 'mine_confirm') {
            self::confirmMine();
        } elseif ($do === 'reviewed') {
            update_option(Store::OPTION_REVIEWED, gmdate('Y-m-d H:i'), false);
            $result = 'reviewed';
        } elseif ($do === 'reset') {
            Store::ensure();
            Store::reset();
            $result = 'reset';
        } elseif ($do === 'bulk') {
            Store::ensure();
            $items = array_map('absint', (array) wp_unslash($_POST['items'] ?? [])); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- absint on every value
            if (self::bulkChoice() === self::MINE) {
                self::toMine($items);
            }
            $result = self::bulk(self::bulkChoice(), $items);
        } elseif ($do === 'bulk_restore') {
            Store::ensure();
            $names = array_map(static fn ($n): string => (string) preg_replace('/[^0-9a-f-]/', '', (string) $n), (array) wp_unslash($_POST['entries'] ?? [])); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- reduced to digits, hex and dashes
            $result = self::bulkRestore(self::bulkChoice(), $names);
        } elseif ($do === 'bulk_vpatch') {
            $mode = self::bulkChoice();
            $slugs = array_map('sanitize_key', (array) wp_unslash($_POST['plugins'] ?? [])); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- sanitize_key on every value
            $done = 0;
            foreach (in_array($mode, self::SHIELD_MODES, true) ? array_slice(array_unique($slugs), 0, self::BULK_MAX) : [] as $slug) {
                $done += \DracoInsomnis\Firewall\PluginShield::setMode($slug, $mode === 'auto' ? '' : $mode) ? 1 : 0;
            }
            $result = $done > 0 ? 'vpatch' : 'vpatch_no';
        } elseif ($do === Remediation::QUARANTINE || $do === Remediation::REPLACE_CORE || (in_array($do, [Remediation::ACCEPT, Remediation::UNACCEPT], true))) {
            Store::ensure();
            $result = self::act($do, absint($_POST['item'] ?? 0));
        } elseif (in_array($do, [Remediation::BLOCK, Remediation::UNBLOCK, Remediation::FIX, Remediation::UNFIX], true) && self::isExposure(absint($_POST['item'] ?? 0))) {
            Store::ensure();
            $result = 'e_' . ExposureFix::run(absint($_POST['item'] ?? 0), $do, get_current_user_id());
        } elseif ($do === Remediation::REVOKE_ADMIN && Requests::needed(Remediation::REVOKE_ADMIN)) {
            Store::ensure();
            $item = Store::item(absint($_POST['item'] ?? 0));
            $can = $item !== null ? Switches::canRevoke((string) $item['item_key'], get_current_user_id()) : Quarantine::MISSING;
            $result = $can === Switches::OK ? 'g_' . Requests::ask(Remediation::REVOKE_ADMIN, (string) $item['id'], (string) $item['item_key'], wp_get_current_user()) : 'w_' . $can;
        } elseif (in_array($do, Switches::ACTIONS, true)) {
            Store::ensure();
            $result = 'w_' . Switches::run(absint($_POST['item'] ?? 0), $do, get_current_user_id());
        } elseif ($do === Remediation::CLEAN_DB) {
            Store::ensure();
            $result = 'x_' . DbClean::run(absint($_POST['item'] ?? 0), get_current_user_id());
        } elseif ($do === Remediation::REPLACE_PLUGIN || $do === Remediation::BLOCK || $do === Remediation::UNBLOCK) {
            Store::ensure();
            $result = self::act($do, absint($_POST['item'] ?? 0));
        } elseif ($do === Remediation::RESTORE) {
            Store::ensure();
            $name = (string) preg_replace('/[^0-9a-f-]/', '', (string) wp_unslash($_POST['entry'] ?? '')); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- reduced to digits, hex and dashes
            $result = 'r_' . Quarantine::restore($name, get_current_user_id());
        } elseif ($do === Remediation::DELETE && Requests::needed(Remediation::DELETE)) {
            Store::ensure();
            $name = (string) preg_replace('/[^0-9a-f-]/', '', (string) wp_unslash($_POST['entry'] ?? '')); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- reduced to digits, hex and dashes
            $entry = Quarantine::entry($name);
            $user = wp_get_current_user();
            $result = $entry === null ? 'd_' . Quarantine::MISSING : (!Package::downloaded($name, (int) $user->ID) ? 'd_' . Package::NOT_DOWNLOADED : 'g_' . Requests::ask(Remediation::DELETE, $name, (string) $entry['key'], $user));
            $entry = '';
        } elseif ($do === 'approve' || $do === 'withdraw') {
            Store::ensure();
            $req = sanitize_key((string) ($_POST['request'] ?? ''));
            $code = (string) preg_replace('/\D/', '', (string) wp_unslash($_POST['code'] ?? '')); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- digits only
            $result = 'g_' . ($do === 'approve' ? Requests::approve($req, wp_get_current_user(), $code) : Requests::withdraw($req, wp_get_current_user()));
            $entry = in_array(substr($result, 2), [Confirm::SENT, Confirm::WRONG], true) ? $req : '';
        } elseif ($do === Remediation::DELETE) {
            Store::ensure();
            $name = (string) preg_replace('/[^0-9a-f-]/', '', (string) wp_unslash($_POST['entry'] ?? '')); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- reduced to digits, hex and dashes
            $code = (string) preg_replace('/\D/', '', (string) wp_unslash($_POST['code'] ?? '')); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- digits only
            $user = wp_get_current_user();
            // With Draco's login MFA, the first press sends the code and the second one, with it, deletes.
            $result = 'd_' . (Package::needsCode($user) && $code === '' ? Package::sendCode($name, $user) : Package::delete($name, $user, $code));
            $entry = in_array(substr($result, 2), [Package::CODE_SENT, Package::CODE_WRONG], true) ? $name : '';
        }
        $anchor = $result === 'a_' . Confirm::SENT || $result === 'a_' . Confirm::WRONG ? '#draco-autoblock' : (str_starts_with($result, 'g_') ? '#draco-requests' : (in_array($result, ['advisories', 'vpatch', 'vpatch_no'], true) ? '#draco-advisories' : (str_starts_with($result, 'q_') || str_starts_with($result, 'r_') || str_starts_with($result, 'c_') || str_starts_with($result, 'p_') || str_starts_with($result, 'x_') || str_starts_with($result, 'd_') ? '#draco-quarantine' : (str_starts_with($result, 'b_') || str_starts_with($result, 'u_') || str_starts_with($result, 'w_') || str_starts_with($result, 'e_') || str_starts_with($result, 'k_') || str_starts_with($result, 'm_') ? '#draco-findings' : (str_starts_with($result, 'a_') ? '#draco-autoblock' : '')))));
        $anchor = $result === 'pqc' ? '#draco-pqc' : $anchor;
        wp_safe_redirect(admin_url('admin.php?page=' . self::SLUG . '&result=' . $result . (($extra ?? '') !== '' ? '&extra=' . $extra : '') . (($entry ?? '') !== '' ? '&entry=' . $entry : '')) . $anchor);
        exit;
    }

    /** One action on one finding, the same as its own button: the result code save() redirects with. */
    private static function act(string $do, int $item): string
    {
        $user = get_current_user_id();
        switch ($do) {
            case Remediation::QUARANTINE:
                return 'q_' . Quarantine::put($item, $user);
            case Remediation::REPLACE_CORE:
                return 'c_' . CoreReplace::run($item, $user);
            case Remediation::REPLACE_PLUGIN:
                $row = Store::item($item);

                return 'p_' . ($row !== null && (string) $row['kind'] === Diff::THEME_FILE ? ThemeReplace::run($item, $user) : PluginReplace::run($item, $user));
            case Remediation::BLOCK:
                return 'b_' . Block::add($item, $user);
            case Remediation::UNBLOCK:
                return 'u_' . Block::remove($item, $user);
            case Remediation::ACCEPT:
            case Remediation::UNACCEPT:
                return Store::remediate($item, $do, $user) ? 'k_' . $do : 'k_no';
        }

        return 'k_no';
    }

    /**
     * One action on every marked finding, each with the same checks as its own button. What could not be
     * done is listed afterwards; past BULK_SECONDS the rest is left for another press.
     *
     * @param list<int> $ids
     */
    private static function bulk(string $what, array $ids): string
    {
        $ids = array_slice(array_values(array_unique(array_filter($ids))), 0, self::BULK_MAX);
        if (!in_array($what, self::bulkActions(), true) || $what === Remediation::REPLACE_CORE || $ids === []) {
            return 'm_none';
        }
        $until = microtime(true) + self::BULK_SECONDS;
        $done = 0;
        $failed = [];
        $left = 0;
        foreach ($ids as $i => $id) {
            if (microtime(true) > $until) {
                $left = count($ids) - $i;
                break;
            }
            $item = Store::item($id);
            $kind = $item !== null ? (string) $item['kind'] : '';
            // «Replace with the official copy» is one choice: WordPress files and plugin files each go their own way.
            $do = $what === Remediation::REPLACE_PLUGIN && $kind === Diff::CORE ? Remediation::REPLACE_CORE : $what;
            $code = $item === null ? 'k_no' : self::bulkOne($do, $id, $kind);
            if ($code === 'k_' . $do || substr($code, 2) === 'ok') {
                $done++;
            } else {
                $failed[] = $item !== null ? (string) ($item['label'] !== '' ? $item['label'] : $item['item_key']) : '#' . $id;
            }
        }
        set_transient(self::bulkKey(), ['what' => $what, 'done' => $done, 'failed' => array_slice($failed, 0, 12), 'more' => max(0, count($failed) - 12), 'left' => $left], 600);

        return 'm_' . $what;
    }

    /** One marked row: the same call as its own button. */
    private static function bulkOne(string $do, int $id, string $kind): string
    {
        $user = get_current_user_id();
        if ($kind === Diff::EXPOSURE && in_array($do, [Remediation::BLOCK, Remediation::UNBLOCK, Remediation::FIX, Remediation::UNFIX], true)) {
            return 'e_' . ExposureFix::run($id, $do, $user);
        }
        if (in_array($do, [Remediation::FIX, Remediation::UNFIX], true)) {
            return 'k_no';
        }
        if (in_array($do, Switches::ACTIONS, true)) {
            return 'w_' . Switches::run($id, $do, $user);
        }
        if ($do === Remediation::CLEAN_DB) {
            return 'x_' . DbClean::run($id, $user);
        }

        return self::act($do, $id);
    }

    /** Several files put back from quarantine at once, each with the checks of its own button. @param list<string> $names */
    private static function bulkRestore(string $what, array $names): string
    {
        $names = array_slice(array_values(array_unique(array_filter($names))), 0, self::BULK_MAX);
        if ($what !== Remediation::RESTORE || $names === []) {
            return 'm_none';
        }
        $until = microtime(true) + self::BULK_SECONDS;
        $done = 0;
        $failed = [];
        $left = 0;
        foreach ($names as $i => $name) {
            if (microtime(true) > $until) {
                $left = count($names) - $i;
                break;
            }
            $entry = Quarantine::entry($name);
            if (Quarantine::restore($name, get_current_user_id()) === Quarantine::OK) {
                $done++;
            } else {
                $failed[] = $entry !== null ? (string) $entry['key'] : $name;
            }
        }
        set_transient(self::bulkKey(), ['what' => $what, 'done' => $done, 'failed' => array_slice($failed, 0, 12), 'more' => max(0, count($failed) - 12), 'left' => $left], 600);

        return 'm_' . $what;
    }

    /** The action chosen in the bar that was pressed: the one above the table or the one below it. */
    private static function bulkChoice(): string
    {
        // phpcs:disable WordPress.Security.NonceVerification.Missing -- save() checked the nonce
        $bottom = sanitize_key((string) ($_POST['bulk_at'] ?? '')) === 'bottom';
        $choice = sanitize_key((string) ($bottom ? ($_POST['bulk_bottom'] ?? '') : ($_POST['bulk'] ?? '')));
        // phpcs:enable WordPress.Security.NonceVerification.Missing

        return $choice;
    }

    /** @return list<string> the bulk actions on offer now */
    private static function bulkActions(): array
    {
        return array_values(array_filter(self::BULK_ACTIONS, static fn (string $a): bool => $a !== Remediation::REVOKE_ADMIN || !Requests::needed(Remediation::REVOKE_ADMIN)));
    }

    private static function bulkKey(): string
    {
        return 'draco_guardia_bulk_' . get_current_user_id();
    }

    /** @return array<string, array{0: string, 1: string}> action => [label, question], in the order the bars list them */
    private static function bulkChoices(): array
    {
        return [
            self::MINE => [__('It was me', 'draco-insomnis'), __('You see the list again and confirm it is you, once for all of them.', 'draco-insomnis')],
            Remediation::ACCEPT => [__('This is expected', 'draco-insomnis'), __('Each marked finding stops counting in the security posture and stays in the history. If one changes or comes back, it is a finding again.', 'draco-insomnis')],
            Remediation::UNACCEPT => [__('No longer expected', 'draco-insomnis'), __('Each marked finding counts as a finding again.', 'draco-insomnis')],
            Remediation::BLOCK => [__('Block access', 'draco-insomnis'), __('Nobody will be able to open the marked files from the web; they stay where they are, so nothing that includes them breaks. Draco checks that the server obeys, file by file.', 'draco-insomnis')],
            Remediation::UNBLOCK => [__('Lift the block', 'draco-insomnis'), __('The marked files can be opened from the web again.', 'draco-insomnis')],
            Remediation::QUARANTINE => [__('Move to quarantine', 'draco-insomnis'), __('The marked files leave their folders and can no longer run. You can put each one back from Quarantine.', 'draco-insomnis')],
            Remediation::REPLACE_PLUGIN => [__('Replace with the official copy', 'draco-insomnis'), __('Draco downloads each marked file from wordpress.org, checks it against the official copy and puts it in place. The modified files are kept in Quarantine, so they can be put back.', 'draco-insomnis')],
            Remediation::CLEAN_DB => [__('Remove the injected code', 'draco-insomnis'), __('In each marked post or widget, only the fragments its row lists are removed; the previous text is kept in Quarantine. One that changed since the scan is left as it is.', 'draco-insomnis')],
            Remediation::FIX => [__('Fix', 'draco-insomnis'), __('Each marked item is fixed as its own «Fix» button says, and checked by asking again; one that is still seen is put back as it was.', 'draco-insomnis')],
            Remediation::UNFIX => [__('Undo the fix', 'draco-insomnis'), __('Each marked setting or rule goes back to what it was before the fix.', 'draco-insomnis')],
            Remediation::DEACTIVATE_PLUGIN => [__('Deactivate', 'draco-insomnis'), __('The marked plugins stop running; their own deactivation code is not run and their files stay. Draco and the plugin that carries it are never deactivated.', 'draco-insomnis')],
            Remediation::ACTIVATE_PLUGIN => [__('Activate again', 'draco-insomnis'), __('The marked plugins run again.', 'draco-insomnis')],
            Remediation::UNSCHEDULE => [__('Unschedule', 'draco-insomnis'), __('Every run of the marked tasks is taken off the schedule and kept, so they can be scheduled again.', 'draco-insomnis')],
            Remediation::RESCHEDULE => [__('Schedule again', 'draco-insomnis'), __('The marked tasks go back on the schedule as they were.', 'draco-insomnis')],
            Remediation::REVOKE_ADMIN => [__('Remove administrator rights', 'draco-insomnis'), __('The marked accounts keep their posts and login but lose every role and are logged out everywhere; their roles are kept. Your own account and the last administrator are never touched.', 'draco-insomnis')],
            Remediation::RESTORE_ADMIN => [__('Give the rights back', 'draco-insomnis'), __('The marked accounts get back the roles they had.', 'draco-insomnis')],
            Remediation::RESTORE => [__('Put back', 'draco-insomnis'), __('The marked files go back where they were and can run again; the marked texts go back with the code that was removed. One whose place is taken now is left in Quarantine.', 'draco-insomnis')],
        ];
    }

    /**
     * The bulk actions one row offers now. «Replace with the official copy» is one choice for WordPress
     * and plugin files alike.
     *
     * @param array<string, mixed> $r
     * @return list<string>
     */
    private static function offered(array $r): array
    {
        $kind = (string) ($r['kind'] ?? '');
        $rem = Remediation::normalise((string) ($r['remediation'] ?? ''));
        $mine = !empty($r['can_mine']) ? [self::MINE] : [];
        if ((int) ($r['item_id'] ?? 0) === 0 || in_array($rem, [Remediation::QUARANTINED, Remediation::DELETED], true)) {
            return $mine;
        }
        $fp = (string) ($r['fingerprint'] ?? '');
        $state = (string) ($r['state'] ?? '');
        $can = array_merge(Remediation::allowed($kind, $fp, $state, $rem), Remediation::acceptance($kind, $fp, $state, $rem));
        $can = array_map(static fn (string $a): string => $a === Remediation::REPLACE_CORE ? Remediation::REPLACE_PLUGIN : $a, $can);

        return array_merge($mine, array_values(array_intersect(self::bulkActions(), $can)));
    }

    /** Whether a row gets a box: it offers something that can be done to several at once. @param array<string, mixed> $r */
    private static function bulkable(array $r): bool
    {
        return self::offered($r) !== [];
    }

    /**
     * The choices of one table's bars: what at least one of its rows offers, in the usual order.
     *
     * @param list<array<string, mixed>> $rows
     * @return array<string, array{0: string, 1: string}>
     */
    private static function tableChoices(array $rows): array
    {
        $any = [];
        foreach ($rows as $r) {
            foreach (self::offered($r) as $a) {
                $any[$a] = true;
            }
        }

        return array_intersect_key(self::bulkChoices(), $any);
    }

    /**
     * The bar above a table, as in WordPress: what to do with the marked rows. Its boxes, and the bar
     * below the table, join it through form="…".
     *
     * @param array<string, array{0: string, 1: string}> $choices
     */
    private static function bulkBar(string $form, array $choices, string $do = 'bulk'): void
    {
        /* translators: %d: number of marked rows */
        echo '<form id="' . esc_attr($form) . '" class="draco-bulk" method="post" action="' . esc_url(admin_url('admin-post.php')) . '" data-count-text="' . esc_attr__('%d marked', 'draco-insomnis') . '">';
        wp_nonce_field(self::ACTION, '_wpnonce', true);
        echo '<input type="hidden" name="action" value="' . esc_attr(self::ACTION) . '"><input type="hidden" name="do" value="' . esc_attr($do) . '">';
        self::bulkControls($form, $choices, 'bulk', 'top', false);
        echo '</form>';
    }

    /** @param array<string, array{0: string, 1: string}> $choices */
    private static function bulkBarBottom(string $form, array $choices): void
    {
        echo '<div class="draco-bulk draco-bulk--bottom" data-form="' . esc_attr($form) . '">';
        self::bulkControls($form, $choices, 'bulk_bottom', 'bottom', true);
        echo '</div>';
    }

    /** @param array<string, array{0: string, 1: string}> $choices */
    private static function bulkControls(string $form, array $choices, string $name, string $at, bool $outside): void
    {
        $join = $outside ? ' form="' . esc_attr($form) . '"' : '';
        echo '<label class="screen-reader-text" for="' . esc_attr($form . '-' . $at) . '">' . esc_html__('What to do with the marked ones', 'draco-insomnis') . '</label>';
        echo '<select name="' . esc_attr($name) . '" id="' . esc_attr($form . '-' . $at) . '"' . $join . '><option value="">' . esc_html__('With the marked ones…', 'draco-insomnis') . '</option>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- $join escaped above
        foreach ($choices as $value => [$label, $question]) {
            echo '<option value="' . esc_attr($value) . '" data-question="' . esc_attr($question) . '">' . esc_html($label) . '</option>';
        }
        echo '</select> <button type="submit" class="button" name="bulk_at" value="' . esc_attr($at) . '"' . $join . ' disabled data-draco-bulk-apply' . Brand::ask('') . '>' . esc_html__('Apply', 'draco-insomnis') . '</button>' // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- $join escaped above, Brand::ask escapes
            . '<span class="draco-bulk__count" aria-live="polite"></span>';
    }

    private static function bulkHeadCell(string $form): string
    {
        return '<th class="draco-check"><input type="checkbox" data-draco-all="' . esc_attr($form) . '" aria-label="' . esc_attr__('Mark all', 'draco-insomnis') . '"></th>';
    }

    /** @param array<string, mixed> $r */
    private static function bulkCell(string $form, array $r, bool $box): string
    {
        if (!$box) {
            return '<td class="draco-check"></td>';
        }

        return self::bulkBox($form, 'items[]', (string) (int) $r['item_id'], (string) (($r['label'] ?? '') !== '' ? $r['label'] : ($r['item_key'] ?? '')));
    }

    private static function bulkBox(string $form, string $name, string $value, string $what): string
    {
        /* translators: %s: the file or item */
        return '<td class="draco-check"><input type="checkbox" name="' . esc_attr($name) . '" value="' . esc_attr($value) . '" form="' . esc_attr($form) . '" aria-label="' . esc_attr(sprintf(__('Mark %s', 'draco-insomnis'), $what)) . '"></td>';
    }

    /** The bars' script: counts the marked rows in both bars, «Mark all» above and below, and the question for the chosen action. */
    private static function bulkScript(): void
    {
        echo '<script>(function(){document.querySelectorAll("form.draco-bulk").forEach(function(f){'
            . 'var id=f.id,bars=[f].concat(Array.prototype.slice.call(document.querySelectorAll(".draco-bulk--bottom[data-form=\""+id+"\"]")));'
            . 'function boxes(){return document.querySelectorAll("input[type=checkbox][form=\""+id+"\"]");}'
            . 'function alls(){return document.querySelectorAll("input[data-draco-all=\""+id+"\"]");}'
            . 'function upd(){var n=0,t=0;boxes().forEach(function(b){t++;if(b.checked){n++;}});var c=n?f.getAttribute("data-count-text").replace("%d",n):"";'
            . 'alls().forEach(function(a){a.checked=t>0&&n===t;a.indeterminate=n>0&&n<t;});'
            . 'bars.forEach(function(bar){var sel=bar.querySelector("select"),btn=bar.querySelector("[data-draco-bulk-apply]"),o=sel.options[sel.selectedIndex];'
            . 'bar.querySelector(".draco-bulk__count").textContent=c;btn.disabled=!n||!sel.value;'
            . 'btn.setAttribute("data-draco-ask",(o&&o.getAttribute("data-question"))||"");btn.setAttribute("data-draco-title",(o&&sel.value?o.text+" · ":"")+c);});}'
            . 'document.addEventListener("change",function(e){var t=e.target;if(t.getAttribute("data-draco-all")===id){boxes().forEach(function(b){b.checked=t.checked;});}'
            . 'var inBar=bars.some(function(bar){return bar.contains(t);});'
            . 'if(inBar||t.getAttribute("data-draco-all")===id||t.getAttribute("form")===id){upd();}});upd();});})();</script>';
    }

    private static function bulkNotice(string $result): void
    {
        $s = get_transient(self::bulkKey());
        delete_transient(self::bulkKey());
        $choices = self::bulkChoices();
        $what = substr($result, 2);
        if ($result === 'm_none' || !is_array($s) || !isset($choices[$what])) {
            Brand::notice('error', __('Mark at least one finding and choose what to do with them.', 'draco-insomnis'));

            return;
        }
        $failed = array_map('strval', (array) ($s['failed'] ?? []));
        $more = (int) ($s['more'] ?? 0);
        $left = (int) ($s['left'] ?? 0);
        $done = (int) ($s['done'] ?? 0);
        $total = $done + count($failed) + $more + $left;
        /* translators: 1: action, such as «Move to quarantine», 2: how many were done, 3: how many were marked */
        Brand::notice($done > 0 ? 'success' : 'error', sprintf(__('«%1$s»: done on %2$d of %3$d.', 'draco-insomnis'), $choices[$what][0], $done, $total));
        if ($failed !== []) {
            /* translators: %d: number of other items */
            $list = implode(', ', $failed) . ($more > 0 ? ' ' . sprintf(__('and %d more', 'draco-insomnis'), $more) : '');
            /* translators: %s: list of files or items */
            Brand::notice('warning', sprintf(__('Not possible on: %s. It was already done, the file is no longer there, or it cannot be done to that kind of finding; its own buttons say what can.', 'draco-insomnis'), $list));
        }
        if ($left > 0) {
            /* translators: %d: number of items */
            Brand::notice('warning', sprintf(__('%d were not reached in time. Mark them and apply it again.', 'draco-insomnis'), $left));
        }
    }

    /** Automatic block, from the Scan card: acts only when the switch changed. Returns 'ok' or an a_ code. */
    /** «Never run PHP files in the media folder from the web», with what the last check found. */
    private static function uploadsPhpSwitch(): void
    {
        $s = UploadsGuard::status();
        $on = UploadsGuard::enabled();
        $hint = __('A flaw in a plugin that lets someone upload a file usually leaves a PHP file in uploads and opens it from the web. Draco tells the server to refuse those requests; images, documents and plugins that load their own files keep working. On by default; it works on servers that read .htaccess (Apache, LiteSpeed), and on nginx your hosting has to do it.', 'draco-insomnis');
        if ($on && UploadsGuard::present()) {
            $hint .= ' ' . __('Checked: the server refuses them.', 'draco-insomnis');
        } elseif ($on && $s['state'] === UploadsGuard::NOT_EFFECTIVE) {
            $hint .= ' ' . __('This server does not read .htaccess files (nginx?): ask your hosting to refuse PHP in wp-content/uploads.', 'draco-insomnis');
        } elseif ($on && $s['state'] === UploadsGuard::NO_WRITE) {
            $hint .= ' ' . __('Draco cannot write the .htaccess of the media folder.', 'draco-insomnis');
        } elseif ($on) {
            $hint .= ' ' . __('Draco writes it and checks it within a minute.', 'draco-insomnis');
        }
        Brand::toggle('uploads_php', $on, __('Never run PHP files in the media folder from the web', 'draco-insomnis'), $hint);
    }

    /** The media folder switch: written and checked at once when it changes («up_<state>»). */
    private static function saveUploadsPhp(): string
    {
        $on = !empty($_POST['uploads_php']); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- save() checked the nonce
        // Unchanged: nothing now (a missing section is written by the scheduled event within a minute).
        if ($on === UploadsGuard::enabled()) {
            return 'ok';
        }

        return 'up_' . UploadsGuard::set($on);
    }

    private static function saveAutoBlock(): string
    {
        // phpcs:disable WordPress.Security.NonceVerification.Missing -- save() checked the nonce
        $user = wp_get_current_user();
        $code = (string) preg_replace('/\D/', '', (string) wp_unslash($_POST['code'] ?? '')); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- digits only
        $on = !empty($_POST['autoblock']);
        // phpcs:enable WordPress.Security.NonceVerification.Missing
        if ($on === AutoBlock::enabled()) {
            return 'ok';
        }
        if (!$on) {
            update_option(AutoBlock::OPTION, 'no', false);
            $result = 'a_off';
        } elseif (Confirm::needed($user) && $code === '') {
            return 'a_' . Confirm::send($user, 'guardia_autoblock');
        } else {
            $checked = Confirm::needed($user) ? Confirm::check($user, 'guardia_autoblock', '', $code) : Confirm::OK;
            if ($checked !== Confirm::OK) {
                return 'a_' . $checked;
            }
            update_option(AutoBlock::OPTION, 'yes', false);
            $result = 'a_on';
        }
        \DracoInsomnis\Shield\Store::ensureTables();
        \DracoInsomnis\Shield\Store::log('0.0.0.0', '0.0.0.0', 'guardia:autoblock', ['score' => 0, 'verdict' => 'human', 'reasons' => ['guardia']], '', ['on' => $result === 'a_on', 'user' => (int) $user->ID]);

        return $result;
    }

    /** «Ask another administrator», from the Scan card: acts only when the switch changed. Returns 'ok' or a g_ code. */
    private static function saveTwoAdmins(): string
    {
        $user = wp_get_current_user();
        $on = !empty($_POST['two_admins']); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- save() checked the nonce
        if ($on === Requests::on()) {
            return 'ok';
        }
        if ($on) {
            if (!Approval::canSwitchOn(Requests::admins())) {
                return 'g_one_admin';
            }
            update_option(Requests::OPTION_ON, 'yes', false);
            $result = 'g_on';
        } elseif (Requests::needed(Approval::SWITCH_OFF)) {
            return 'g_' . Requests::ask(Approval::SWITCH_OFF, '', '', $user);
        } else {
            update_option(Requests::OPTION_ON, 'no', false);
            $result = 'g_off';
        }
        \DracoInsomnis\Shield\Store::ensureTables();
        \DracoInsomnis\Shield\Store::log('0.0.0.0', '0.0.0.0', 'guardia:two_admins', ['score' => 0, 'verdict' => 'human', 'reasons' => ['guardia']], '', ['on' => $result === 'g_on', 'user' => (int) $user->ID]);

        return $result;
    }

    public static function render(): void
    {
        $result = sanitize_key((string) ($_GET['result'] ?? '')); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- display only
        $last = Scanner::last();
        Brand::open(__('Vigía', 'draco-insomnis'), __('Watches administrators, plugins, configuration files, PHP files in uploads and scheduled tasks. The first scan is the baseline, which you review once; after that only what is new, changes or comes back after being removed is shown. Vigía changes nothing by itself unless you switch on automatic block: from the lists below you can block a suspicious file, move it to quarantine, where it cannot run, and put it back.', 'draco-insomnis') . ' ' . __('WordPress core files and the files of plugins from wordpress.org are compared with the official checksums.', 'draco-insomnis') . ' ' . __('Every installed theme, active or not, is compared with its release on wordpress.org, or watched for changes when it is not there, and the home page is read as a visitor gets it on a Windows computer, a Mac and a phone, to find code loaded from new sites and the marks of ClickFix (a fake «verify you are human» box that tells visitors to paste a command).', 'draco-insomnis'), __('Watches the site and isolates dangerous files when possible.', 'draco-insomnis'));
        $extra = sanitize_key((string) ($_GET['extra'] ?? '')); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- display only
        // What was just done: in the panel in the middle of the screen, not a line at the top.
        Brand::intoPanel(static function () use ($result, $extra, $last): void {
            self::resultNotice($result, $last);
            if (str_starts_with($extra, 'a_') || str_starts_with($extra, 'g_')) {
                self::resultNotice($extra, $last);
            }
        });
        if ($last !== null && isset($last['partial'][Diff::CORE])) {
            /* translators: %s: reason, such as «wordpress.org answered HTTP 503.» */
            Brand::notice('warning', sprintf(__('WordPress core files were not checked in the last scan: %s They are checked again on the next one.', 'draco-insomnis'), (string) $last['partial'][Diff::CORE]));
        }
        if ($last !== null && isset($last['partial'][Diff::PLUGIN_FILE]) && $last['partial'][Diff::PLUGIN_FILE] !== 'not_checked') {
            /* translators: %s: reason, such as «wordpress.org answered HTTP 503.» */
            Brand::notice('warning', sprintf(__('Some plugins were not compared with wordpress.org in the last scan: %s They are compared again on the next one.', 'draco-insomnis'), (string) $last['partial'][Diff::PLUGIN_FILE]));
        }
        if ($last !== null && isset($last['partial'][Diff::EXPOSURE]) && $last['partial'][Diff::EXPOSURE] !== 'not_checked') {
            /* translators: %s: reason */
            Brand::notice('warning', sprintf(__('What the site shows to the web was not checked in the last scan: %s It is checked again on the next one.', 'draco-insomnis'), (string) $last['partial'][Diff::EXPOSURE]));
        }
        if ($last !== null && isset($last['partial'][Diff::THEME_FILE]) && $last['partial'][Diff::THEME_FILE] !== 'not_checked') {
            /* translators: %s: reason */
            Brand::notice('warning', sprintf(__('The theme was not compared with wordpress.org in the last scan: %s It is compared again on the next one.', 'draco-insomnis'), (string) $last['partial'][Diff::THEME_FILE]));
        }
        if ($last !== null && isset($last['partial'][Diff::PAGE]) && $last['partial'][Diff::PAGE] !== 'not_checked') {
            /* translators: %s: reason */
            Brand::notice('warning', sprintf(__('The home page was not read as a visitor in the last scan: %s It is read again on the next one.', 'draco-insomnis'), (string) $last['partial'][Diff::PAGE]));
        }
        if ($last !== null && $last['truncated']) {
            /* translators: %d: number of files */
            Brand::notice('error', sprintf(__('Uploads holds more than %d PHP files: only the first ones were looked at. Media folders should hold none.', 'draco-insomnis'), Inventory::MAX_UPLOAD_FILES));
        }

        $seal = $last !== null ? Store::verifySeal() : null;
        if ($seal !== null && $seal['broken'] > 0) {
            /* translators: %d: number of the entry */
            Brand::notice('error', sprintf(__('Vigía\'s record was changed: entry %d no longer matches its seal (it, or the one before it, was edited or deleted in the database). What it says from there on cannot be trusted.', 'draco-insomnis'), $seal['broken']));
        } elseif ($seal !== null && !$seal['head_ok']) {
            Brand::notice('error', __('Vigía\'s record was changed: its last entries were removed from the database (the stored seal is not the last one).', 'draco-insomnis'));
        }
        self::changesNotice();
        $state = self::state();
        Brand::card('visibility', __('Scan', 'draco-insomnis'), $last === null ? __('No scan yet.', 'draco-insomnis') : self::lastLine($last), Brand::pill(Brand::stateLabel($state), $state));
        echo self::form('scan'); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
        submit_button($last === null ? __('Take the baseline', 'draco-insomnis') : __('Scan now', 'draco-insomnis'), 'primary', 'submit', false);
        echo '</form>';
        if ($last !== null) {
            $counts = Store::counts();
            echo '<p class="description" style="margin-top:10px">';
            $parts = [];
            foreach (self::kinds() as $kind => $label) {
                $parts[] = esc_html($label) . ': <strong>' . (int) ($counts[$kind] ?? 0) . '</strong>';
            }
            echo implode(' · ', $parts) . '</p>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped above
            if ($seal !== null && $seal['sealed'] > 0 && $seal['broken'] === 0 && $seal['head_ok']) {
                echo '<p class="description">' . esc_html(sprintf(
                    /* translators: 1: number of entries, 2: the first characters of a SHA-256 */
                    __('Record intact: %1$d sealed entries, last seal %2$s.', 'draco-insomnis'),
                    $seal['sealed'],
                    Seal::short($seal['last'])
                )) . ($seal['unsealed'] > 0 ? ' ' . esc_html(sprintf(
                    /* translators: %d: number of entries */
                    __('%d older entries are from before the record was sealed.', 'draco-insomnis'),
                    $seal['unsealed']
                )) : '') . '</p>';
            }
            $unchecked = array_map('strval', (array) ($last['unchecked'] ?? []));
            if ($unchecked !== []) {
                /* translators: %s: plugin folders */
                echo '<p class="description">' . esc_html(sprintf(__('Not on wordpress.org, so their files are not compared: %s', 'draco-insomnis'), implode(', ', $unchecked))) . '</p>';
            }
            self::themesNotOnOrg(array_map('strval', (array) ($last['unchecked_themes'] ?? [])));
        }
        echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '" style="margin-top:14px">';
        wp_nonce_field(self::ACTION);
        echo '<input type="hidden" name="action" value="' . esc_attr(self::ACTION) . '"><input type="hidden" name="do" value="settings">';
        $next = Scanner::next();
        Brand::toggle('auto', Scanner::autoEnabled(), __('Scan by itself twice a day', 'draco-insomnis'), $last === null ? __('Starts after you take the baseline.', 'draco-insomnis') : (Scanner::inProgress() ? __('A scan is going on now, a few seconds at a time.', 'draco-insomnis')
            /* translators: %s: date and time (UTC) */
            : ($next !== false ? sprintf(__('Next one: %s UTC. It reads files a few seconds at a time, so the site does not slow down.', 'draco-insomnis'), gmdate('Y-m-d H:i', (int) $next)) : '')));
        $to = Alerts::recipients();
        /* translators: %s: e-mail addresses */
        Brand::toggle('alerts', Alerts::enabled(), __('E-mail me when a scan finds something medium or worse', 'draco-insomnis'), $to !== [] ? sprintf(__('To %s: the site address and the administrators\' recovery e-mails. At most 6 a day.', 'draco-insomnis'), implode(', ', $to)) : '');
        self::uploadsPhpSwitch();
        self::autoBlockSwitch($result);
        self::twoAdminsSwitch();
        echo '<p style="margin-top:12px">';
        submit_button(__('Save', 'draco-insomnis'), 'primary', 'submit', false);
        echo '</p></form>';
        Brand::cardEnd();
        self::requestsCard($result);
        if ($last !== null) {
            PostureCard::render(); // docs/adr/0006
        }

        self::mineCard();
        self::advisoriesCard();
        if ($last !== null && get_option(Store::OPTION_REVIEWED, '') === '') {
            self::baselineCard();
        }
        if ($last !== null) {
            self::findingsCard();
        }
        // docs/adr/0012
        Cards::thirdParties(static fn (string $do): string => self::form($do));
        Cards::clam();
        PqcCard::render(static fn (string $do): string => self::form($do)); // docs/adr/0015
        self::quarantineCard();
        self::switchedOffCard();
        self::bulkScript();
        if ($last !== null) {
            self::resetCard();
        }
        Brand::close();
    }

    /**
     * The themes that are not on wordpress.org, each with «Trust this theme» or who trusted it (docs/adr/0012).
     *
     * @param list<string> $unchecked the last scan's themes not on wordpress.org
     */
    private static function themesNotOnOrg(array $unchecked): void
    {
        $trusted = TrustedThemes::all();
        $slugs = array_values(array_unique(array_merge($unchecked, array_keys($trusted))));
        if ($slugs === []) {
            return;
        }
        echo '<p class="description">' . esc_html__('Themes not on wordpress.org: their code files are watched, and a change after the baseline is a finding. Trust the ones that are yours: their files are marked as expected, and Draco keeps watching them.', 'draco-insomnis') . '</p><ul class="draco-trust-list" style="margin:4px 0 0 18px;list-style:disc">';
        foreach ($slugs as $slug) {
            $t = $trusted[$slug] ?? null;
            echo '<li style="margin:4px 0"><code>' . esc_html($slug) . '</code> ';
            if ($t !== null) {
                $who = get_userdata($t['by']);
                echo Brand::pill(__('Trusted', 'draco-insomnis'), 'on') . ' ' . esc_html(sprintf( // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- pill escapes
                    /* translators: 1: user name, 2: date and time (UTC), 3: theme version */
                    __('by %1$s on %2$s UTC, version %3$s', 'draco-insomnis'),
                    $who instanceof \WP_User ? $who->user_login : '#' . $t['by'],
                    gmdate('Y-m-d H:i', $t['at']),
                    $t['version'] !== '' ? $t['version'] : '?'
                )) . ' ';
                echo self::form('untrust_theme') . '<input type="hidden" name="theme" value="' . esc_attr($slug) . '"><button type="submit" class="button button-small">' . esc_html__('Stop trusting', 'draco-insomnis') . '</button></form>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- form() escapes
            } elseif (in_array($slug, $unchecked, true)) {
                $label = __('Trust this theme', 'draco-insomnis');
                echo self::form('trust_theme') . '<input type="hidden" name="theme" value="' . esc_attr($slug) . '"><button type="submit" class="button button-small"' . Brand::ask(__('Its files as they are now are marked as expected. Draco keeps watching them: a change without a new version of the theme is still a finding. Trust it?', 'draco-insomnis'), $label) . '>' . esc_html($label) . '</button></form>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- form() and ask() escape
            }
            echo '</li>';
        }
        echo '</ul>';
    }

    /** @param array{at: int, baseline: bool, restore: bool, truncated: bool, items: int, events: array<string, int>, worst: string} $last */
    private static function summary(array $last): string
    {
        if ($last['baseline']) {
            /* translators: %d: number of items */
            return sprintf(__('Baseline taken: %d items. Review the list below once.', 'draco-insomnis'), $last['items']);
        }
        if ($last['restore']) {
            return __('Many items came back at once: it looks like a restored backup. Check that you restored one.', 'draco-insomnis');
        }
        $e = $last['events'];
        $news = (int) ($e[Diff::NEW] ?? 0) + (int) ($e[Diff::CHANGED] ?? 0) + (int) ($e[Diff::BACK] ?? 0);
        if ($news === 0) {
            return __('Scan finished: nothing new.', 'draco-insomnis');
        }

        /* translators: 1: new items, 2: changed items, 3: items that came back */
        return sprintf(__('Scan finished: %1$d new, %2$d changed, %3$d came back.', 'draco-insomnis'), (int) ($e[Diff::NEW] ?? 0), (int) ($e[Diff::CHANGED] ?? 0), (int) ($e[Diff::BACK] ?? 0));
    }

    /** @param array<string, mixed> $last */
    private static function lastLine(array $last): string
    {
        /* translators: 1: date and time (UTC), 2: number of items */
        return sprintf(__('Last scan: %1$s UTC · %2$d items watched', 'draco-insomnis'), gmdate('Y-m-d H:i', (int) $last['at']), (int) $last['items'])
            . (!empty($last['auto']) ? ' · ' . __('automatic', 'draco-insomnis') : '');
    }

    private static function baselineCard(): void
    {
        $rows = Store::baseline();
        Brand::card('list-view', __('Review the baseline', 'draco-insomnis'), __('What was already on the site at the first scan. Check that you know every administrator, must-use plugin and PHP file in uploads: one you do not recognise may be left over from an old intrusion.', 'draco-insomnis'), '', 'warn');
        $kinds = self::kinds();
        $shown = 0;
        $gone = 0;
        $live = [];
        foreach ($rows as $r) {
            // What is no longer there needs no review (it was removed after the baseline).
            $file = (string) $r['kind'] === Diff::CORE ? ABSPATH . ltrim((string) $r['item_key'], '/') : '';
            $held = (string) ($r['remediation'] ?? '') === Remediation::QUARANTINED;
            if (!$held && ((string) $r['state'] !== Diff::PRESENT || ($file !== '' && !is_file($file)))) {
                $gone++;
                continue;
            }
            // The level the baseline stored may come from older rules: what cannot run anything is a note now.
            if (!$held && $file !== '' && (string) ($r['severity'] ?? '') !== Diff::INFO) {
                $head = @file_get_contents($file, false, null, 0, 4096);
                if (is_string($head) && CoreFiles::harmless(basename($file), $head)) {
                    $r['severity'] = Diff::INFO;
                }
            }
            $live[] = $r;
        }
        $rows = $live;
        $form = 'draco-bulk-baseline';
        $choices = self::tableChoices(array_slice($rows, 0, self::BASELINE_ROWS));
        $boxes = $choices !== [];
        if ($boxes) {
            self::bulkBar($form, $choices);
        }
        echo '<div class="draco-table-wrap"><table class="widefat striped draco-table"><thead><tr>' . ($boxes ? self::bulkHeadCell($form) : '') . '<th>' . esc_html__('Type', 'draco-insomnis') . '</th><th>' . esc_html__('Item', 'draco-insomnis') . '</th><th>' . esc_html__('Level', 'draco-insomnis') . '</th><th>' . esc_html__('Action', 'draco-insomnis') . '</th></tr></thead><tbody>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- bulkHeadCell escapes
        foreach ($rows as $r) {
            if (++$shown > self::BASELINE_ROWS) {
                break;
            }
            $sev = (string) ($r['severity'] ?? Diff::INFO);
            echo '<tr>' . ($boxes ? self::bulkCell($form, $r, self::bulkable($r)) : '') . '<td>' . esc_html($kinds[(string) $r['kind']] ?? (string) $r['kind']) . '</td><td><code>' . esc_html((string) ($r['label'] !== '' ? $r['label'] : $r['item_key'])) . '</code></td><td>' . ($sev === Diff::INFO ? '' : self::severityPill($sev)) . '</td><td>' . self::actionCell($r) . '</td></tr>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- pill and actionCell escape
        }
        if ($rows === []) {
            Brand::emptyRow(4, __('Nothing in the baseline.', 'draco-insomnis'));
        }
        echo '</tbody>' . ($boxes ? '<tfoot><tr>' . self::bulkHeadCell($form) . '<td colspan="4"></td></tr></tfoot>' : '') . '</table></div>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- bulkHeadCell escapes
        if ($boxes) {
            self::bulkBarBottom($form, $choices);
        }
        if (count($rows) > self::BASELINE_ROWS) {
            /* translators: %d: number of rows shown */
            echo '<p class="description">' . esc_html(sprintf(__('Only the first %d are shown.', 'draco-insomnis'), self::BASELINE_ROWS)) . '</p>';
        }
        if ($gone > 0) {
            /* translators: %d: number of items removed since the baseline */
            echo '<p class="description">' . esc_html(sprintf(__('No longer on the site, so not listed: %d', 'draco-insomnis'), $gone)) . '</p>';
        }
        echo '<p style="margin-top:12px">' . self::form('reviewed'); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
        submit_button(__('I have reviewed this list', 'draco-insomnis'), 'secondary', 'submit', false);
        echo '</form></p>';
        Brand::cardEnd();
    }

    private static function findingsCard(): void
    {
        $all = Origins::of(Store::findings(self::FINDINGS_READ));
        $open = array_values(array_filter($all, static fn (array $r): bool => $r['origin'] === Origin::UNCONFIRMED && $r['mine'] === null));
        $only = sanitize_key((string) ($_GET['origin'] ?? '')) === Origin::UNCONFIRMED; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- display only
        $rows = array_slice($only ? $open : $all, 0, self::FINDINGS_SHOWN);
        // «It was me» answers for everything open about an item, so its newest row offers it for the older ones.
        $mine = [];
        foreach ($all as $r) {
            $mine[(int) $r['item_id']] = !empty($mine[(int) $r['item_id']]) || $r['can_mine'];
        }
        echo '<div id="draco-findings"></div>';
        Brand::card('warning', __('Findings', 'draco-insomnis'), __('What appeared, changed or came back after the baseline, newest first. Something that comes back after being removed rebuilds itself: each return raises the level.', 'draco-insomnis') . ' ' . __('«Origin» says whether somebody confirmed it. «Changed without confirmation» means that Draco does not know who did it, not that it is an attack: check it and, if it was you, press «It was me».', 'draco-insomnis'));
        if (!StepUp::active()) {
            Brand::notice('info', __('Draco is not asking for a confirmation before changing the site\'s code (Login), so what people do in the dashboard is shown as «Done by…, not confirmed». That is not a warning about them.', 'draco-insomnis'));
        }
        self::originFilter($only, count($open));
        foreach ($rows as $i => $r) {
            $rows[$i]['can_mine'] = $mine[(int) $r['item_id']];
        }
        $form = 'draco-bulk-findings';
        $choices = self::tableChoices($rows);
        $boxes = $choices !== [];
        if ($boxes) {
            self::bulkBar($form, $choices);
        }
        $head = $boxes ? self::bulkHeadCell($form) : '';
        echo '<div class="draco-table-wrap"><table class="widefat striped draco-table"><thead><tr>' . $head . '<th>' . esc_html__('Date (UTC)', 'draco-insomnis') . '</th><th>' . esc_html__('What', 'draco-insomnis') . '</th><th>' . esc_html__('Type', 'draco-insomnis') . '</th><th>' . esc_html__('Item', 'draco-insomnis') . '</th><th>' . esc_html__('Origin', 'draco-insomnis') . '</th><th>' . esc_html__('Level', 'draco-insomnis') . '</th><th>' . esc_html__('Action', 'draco-insomnis') . '</th></tr></thead><tbody>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- bulkHeadCell escapes
        $kinds = self::kinds();
        $acted = [];
        foreach ($rows as $r) {
            // The buttons go on the newest row of each item: older rows are its history.
            $item = (int) ($r['item_id'] ?? 0);
            $newest = !isset($acted[$item]);
            $cell = $newest ? ($r['can_mine'] ? self::button(self::MINE, $item, __('It was me', 'draco-insomnis'), '') . ' ' : '') . self::actionCell($r) : '';
            $acted[$item] = true;
            echo '<tr>' . ($boxes ? self::bulkCell($form, $r, $newest && self::bulkable($r)) : ''); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- bulkCell escapes
            echo '<td>' . esc_html(substr((string) $r['observed_at'], 0, 16)) . '</td><td>' . esc_html(self::eventLabel((string) $r['event'], (int) $r['back_count'])) . '</td><td>' . esc_html($kinds[(string) $r['kind']] ?? (string) $r['kind'])
                . '</td><td><code>' . esc_html((string) ($r['details'] !== '' ? $r['details'] : $r['item_key'])) . '</code></td><td>' . self::originCell($r) . '</td><td>' . self::severityPill((string) $r['severity']) . '</td><td>' . $cell . '</td></tr>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- originCell, pill and actionCell escape
        }
        if ($rows === []) {
            Brand::emptyRow(7, $only ? __('Nothing without confirmation.', 'draco-insomnis') : __('Nothing new since the baseline.', 'draco-insomnis'));
        }
        echo '</tbody>' . ($boxes ? '<tfoot><tr>' . self::bulkHeadCell($form) . '<td colspan="7"></td></tr></tfoot>' : '') . '</table></div>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- bulkHeadCell escapes
        if ($boxes) {
            self::bulkBarBottom($form, $choices);
        }
        Brand::cardEnd();
    }

    /** «All» and «Without confirmation». */
    private static function originFilter(bool $only, int $open): void
    {
        $url = admin_url('admin.php?page=' . self::SLUG);
        $links = [
            [$url . '#draco-findings', __('All', 'draco-insomnis'), !$only],
            /* translators: %d: number of findings */
            [$url . '&origin=' . Origin::UNCONFIRMED . '#draco-findings', sprintf(__('Without confirmation (%d)', 'draco-insomnis'), $open), $only],
        ];
        $out = [];
        foreach ($links as [$to, $label, $here]) {
            $out[] = '<a href="' . esc_url($to) . '"' . ($here ? ' class="current" aria-current="page"' : '') . '>' . esc_html($label) . '</a>';
        }
        echo '<p class="draco-origin-filter">' . implode(' | ', $out) . '</p>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped above
    }

    /** Where a finding comes from, and who answered for it since. @param array<string, mixed> $r a row of Origins::of() */
    private static function originCell(array $r): string
    {
        $origin = (string) $r['origin'];
        if ($origin === '') {
            return '—';
        }
        $text = esc_html(Origins::text($origin, $r['change']));
        if ($origin === Origin::UNCONFIRMED) {
            $text = '<strong>' . $text . '</strong>';
        }
        if ($r['mine'] === null) {
            return $text;
        }

        return $text . '<br>' . esc_html(sprintf(
            /* translators: 1: user name, 2: date and time (UTC), 3: how: passkey, login app or code by e-mail */
            __('Afterwards, «It was me»: %1$s, %2$s UTC, %3$s', 'draco-insomnis'),
            (string) $r['mine']['who'],
            substr((string) $r['mine']['at'], 0, 16),
            Origins::how((string) $r['mine']['how'])
        ));
    }

    /** The record of operations is what «confirmed» rests on: say it when somebody touched it. */
    private static function changesNotice(): void
    {
        $seal = Changes::verify();
        if ($seal['broken'] > 0) {
            /* translators: %d: number of the entry */
            Brand::notice('error', sprintf(__('The record of operations was changed: entry %d no longer matches its seal. The changes that rested on it are shown as not confirmed.', 'draco-insomnis'), $seal['broken']));
        } elseif (!$seal['head_ok']) {
            Brand::notice('error', __('The record of operations was changed: its last entries were removed from the database. The changes that rested on them are shown as not confirmed.', 'draco-insomnis'));
        }
    }

    /** Sends to the list to confirm: everything open about these items. @param list<int> $items */
    private static function toMine(array $items): void
    {
        $ids = [];
        foreach (Origins::of(Store::findings(self::FINDINGS_READ)) as $f) {
            if ($f['can_mine'] && in_array((int) $f['item_id'], $items, true)) {
                $ids[] = (int) $f['id'];
            }
        }
        self::mineRedirect(array_slice($ids, 0, self::BULK_MAX), $ids === [] ? 'none' : '');
    }

    /** @param list<int> $ids */
    private static function mineRedirect(array $ids, string $step): void
    {
        wp_safe_redirect(admin_url('admin.php?page=' . self::SLUG . '&mine=' . implode(',', $ids) . ($step !== '' ? '&step=' . $step : '')) . '#draco-mine');
        exit;
    }

    /**
     * One step of the confirmation of «It was me». It is always asked, also inside the minutes after another
     * one: those belong to the session, and a stolen session must not answer for its own work.
     */
    private static function confirmMine(): void
    {
        $ids = self::mineIds(Input::post('ids'));
        $how = Input::post('how');
        $step = in_array($how, ['passkey', 'app', 'send', 'email'], true) ? StepUp::act($how, wp_get_current_user()) : 'failed';
        if ($step !== 'ok') {
            self::mineRedirect($ids, $step);
        }
        self::mineRedirect([], 'done' . Origins::accept($ids, wp_get_current_user(), $how));
    }

    /** @return list<int> */
    private static function mineIds(string $list): array
    {
        return array_slice(array_values(array_unique(array_filter(array_map('absint', explode(',', $list))))), 0, self::BULK_MAX);
    }

    /** «It was me»: the list, and the confirmation under it. */
    private static function mineCard(): void
    {
        // phpcs:disable WordPress.Security.NonceVerification.Recommended -- display only
        if (!isset($_GET['mine'])) {
            return;
        }
        $ids = self::mineIds(Input::get('mine'));
        $step = sanitize_key((string) ($_GET['step'] ?? ''));
        // phpcs:enable
        echo '<div id="draco-mine"></div>';
        if (preg_match('/^done(\d+)$/', $step, $m) === 1) {
            /* translators: %d: number of changes */
            Brand::notice('success', sprintf(_n('%d change is yours now. The history keeps that it was not confirmed at first.', '%d changes are yours now. The history keeps that they were not confirmed at first.', (int) $m[1], 'draco-insomnis'), (int) $m[1]), '', '', true);

            return;
        }
        $rows = $ids === [] ? [] : array_values(array_filter(Origins::of(Store::findings(self::BULK_MAX, $ids)), static fn (array $r): bool => $r['can_mine']));
        if ($rows === []) {
            Brand::notice('warning', __('There is nothing to answer for there: somebody already did, or those changes were confirmed.', 'draco-insomnis'), '', '', true);

            return;
        }
        Brand::card('lock', __('Was it you?', 'draco-insomnis'), __('Read the list. If you made all these changes, confirm it is you. If there is one you do not recognise, go back and leave it out: your confirmation says you made it.', 'draco-insomnis'));
        StepUp::notice($step, true);
        $kinds = self::kinds();
        echo '<div class="draco-table-wrap"><table class="widefat striped draco-table"><thead><tr><th>' . esc_html__('Date (UTC)', 'draco-insomnis') . '</th><th>' . esc_html__('What', 'draco-insomnis') . '</th><th>' . esc_html__('Type', 'draco-insomnis') . '</th><th>' . esc_html__('Item', 'draco-insomnis') . '</th><th>' . esc_html__('Origin', 'draco-insomnis') . '</th></tr></thead><tbody>';
        foreach ($rows as $r) {
            echo '<tr><td>' . esc_html(substr((string) $r['observed_at'], 0, 16)) . '</td><td>' . esc_html(self::eventLabel((string) $r['event'], (int) $r['back_count'])) . '</td><td>' . esc_html($kinds[(string) $r['kind']] ?? (string) $r['kind']) . '</td><td><code>' . esc_html((string) ($r['details'] !== '' ? $r['details'] : $r['item_key'])) . '</code></td><td>' . self::originCell($r) . '</td></tr>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- originCell escapes
        }
        echo '</tbody></table></div><div style="margin-top:14px">';
        $list = implode(',', array_column($rows, 'id'));
        StepUp::ways(wp_get_current_user(), static function (string $how) use ($list): void {
            echo str_replace('style="display:inline"', 'style="margin:0 0 14px"', self::form('mine_confirm')) . '<input type="hidden" name="how" value="' . esc_attr($how) . '"><input type="hidden" name="ids" value="' . esc_attr($list) . '">'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- form() escapes
        }, false);
        echo '<p><a href="' . esc_url(admin_url('admin.php?page=' . self::SLUG)) . '#draco-findings">' . esc_html__('Go back without answering', 'draco-insomnis') . '</a></p></div>';
        Brand::cardEnd();
    }

    /**
     * The buttons of one finding (docs/adr/0002): what it offers now, or where it is.
     *
     * @param array<string, mixed> $r
     */
    private static function actionCell(array $r): string
    {
        $kind = (string) ($r['kind'] ?? '');
        $rem = Remediation::normalise((string) ($r['remediation'] ?? ''));
        if ($rem === Remediation::QUARANTINED) {
            return Brand::pill(__('In quarantine', 'draco-insomnis'), 'warn');
        }
        if ($rem === Remediation::DELETED) {
            return Brand::pill(__('Deleted', 'draco-insomnis'), 'off');
        }
        $allowed = Remediation::allowed($kind, (string) ($r['fingerprint'] ?? ''), (string) ($r['state'] ?? ''), $rem);
        $accept = Remediation::acceptance($kind, (string) ($r['fingerprint'] ?? ''), (string) ($r['state'] ?? ''), $rem);
        $id = (int) ($r['item_id'] ?? 0);
        if ($id === 0 || ($allowed === [] && $accept === [])) {
            return '';
        }
        if ($accept !== [] && $allowed === []) {
            return self::acceptButtons($accept, $id, $rem);
        }
        $out = $rem === Remediation::BLOCKED ? Brand::pill(__('Blocked', 'draco-insomnis'), 'warn') . ' ' : '';
        if ($kind === Diff::EXPOSURE) {
            return $out . self::exposureButtons($allowed, $id, (string) ($r['fingerprint'] ?? ''), (string) ($r['item_key'] ?? ''));
        }
        if (in_array(Remediation::BLOCK, $allowed, true)) {
            $out .= self::button(Remediation::BLOCK, $id, __('Block access', 'draco-insomnis'), __('Nobody will be able to open this file from the web; it stays where it is, so nothing that includes it breaks. Draco checks that the server obeys. Block it?', 'draco-insomnis')) . ' ';
        }
        if (in_array(Remediation::UNBLOCK, $allowed, true)) {
            $out .= self::button(Remediation::UNBLOCK, $id, __('Lift the block', 'draco-insomnis'), __('The file can be opened from the web again. Lift the block?', 'draco-insomnis')) . ' ';
        }
        $out .= self::switchButtons($allowed, $id, (string) ($r['item_key'] ?? ''));
        $out .= self::acceptButtons($accept, $id, $rem);
        if (in_array(Remediation::CLEAN_DB, $allowed, true)) {
            $out .= self::cleanButton($id, (string) ($r['item_key'] ?? ''));
        }
        if (in_array(Remediation::REPLACE_PLUGIN, $allowed, true)) {
            $out .= self::button(Remediation::REPLACE_PLUGIN, $id, __('Replace with the official copy', 'draco-insomnis'), $kind === Diff::THEME_FILE
                ? __('Draco downloads the installed version of the theme from wordpress.org, takes this file from it, checks it and puts it in place. The modified file is kept in Quarantine, so it can be put back. Replace it?', 'draco-insomnis')
                : __('Draco downloads this file from wordpress.org for the installed version of the plugin, checks it against the official checksum and puts it in place. The modified file is kept in Quarantine, so it can be put back. Replace it?', 'draco-insomnis')) . ' ';
        }
        if (in_array(Remediation::REPLACE_CORE, $allowed, true)) {
            $out .= self::button(Remediation::REPLACE_CORE, $id, __('Replace with the official copy', 'draco-insomnis'), __('Draco downloads this file from wordpress.org for your WordPress version, checks it against the official checksum and puts it in place. The modified file is kept in Quarantine, so it can be put back. Replace it?', 'draco-insomnis')) . ' ';
        }
        if (!in_array(Remediation::QUARANTINE, $allowed, true)) {
            return $out;
        }
        $warn = in_array($kind, [Diff::MU_PLUGIN, Diff::DROPIN], true)
            ? __('This file runs on every page. Moving it stops it: if it belongs to your hosting or a plugin, that feature stops too. You can put it back from Quarantine. Move it?', 'draco-insomnis')
            : __('The file leaves its folder and can no longer run. You can put it back from Quarantine. Move it?', 'draco-insomnis');

        return $out . self::button(Remediation::QUARANTINE, $id, __('Move to quarantine', 'draco-insomnis'), $warn);
    }

    /**
     * The notice for one result code of save().
     *
     * @param array<string, mixed>|null $last
     */
    private static function resultNotice(string $result, ?array $last): void
    {
        if ($result === 'busy') {
            Brand::notice('warning', __('A scan is already running. Try again in a few minutes.', 'draco-insomnis'));
        } elseif ($result === 'scanned' && $last !== null) {
            $mailed = (int) ($last['mailed'] ?? 0);
            $auto = (array) ($last['autoblocked'] ?? []);
            if ($auto !== []) {
                /* translators: %s: files */
                Brand::notice('warning', sprintf(__('Blocked by itself (looks like a known web shell): %s. Look at it in Findings: move it to quarantine, or lift the block.', 'draco-insomnis'), implode(', ', array_map(static fn ($id): string => Diff::keyOf((string) $id), $auto))));
            }
            /* translators: %d: number of addresses */
            Brand::notice($last['worst'] === Diff::HIGH || $last['worst'] === Diff::CRITICAL_LEVEL ? 'error' : 'success', self::summary($last) . ($mailed > 0 ? ' ' . sprintf(__('An e-mail went to %d addresses.', 'draco-insomnis'), $mailed) : ''));
        } elseif ($result === 'ok') {
            Brand::notice('success', __('Changes saved.', 'draco-insomnis'));
        } elseif ($result === 'advisories') {
            Brand::notice('success', __('Known vulnerabilities checked.', 'draco-insomnis'));
        } elseif ($result === 'vpatch') {
            Brand::notice('success', __('Plugin shield saved.', 'draco-insomnis'));
        } elseif ($result === 'vpatch_no') {
            Brand::notice('error', __('That plugin is not shielded now (it was updated or switched off).', 'draco-insomnis'));
        } elseif ($result === 'reviewed') {
            Brand::notice('success', __('Baseline marked as reviewed.', 'draco-insomnis'));
        } elseif ($result === 'reset') {
            Brand::notice('success', __('Vigía was emptied. The next scan takes a new baseline.', 'draco-insomnis'));
        } elseif (str_starts_with($result, 'q_') || str_starts_with($result, 'r_') || str_starts_with($result, 'c_') || str_starts_with($result, 'p_')) {
            self::remediationNotice($result);
        } elseif (str_starts_with($result, 'x_')) {
            self::cleanNotice($result);
        } elseif (str_starts_with($result, 'w_')) {
            self::switchNotice($result);
        } elseif (str_starts_with($result, 'e_')) {
            self::exposureNotice($result);
        } elseif (str_starts_with($result, 'k_')) {
            $texts = [
                'k_' . Remediation::ACCEPT => ['success', __('Marked as expected: it no longer counts in the security posture. If it changes or comes back, it is a finding again.', 'draco-insomnis')],
                'k_' . Remediation::UNACCEPT => ['success', __('It counts as a finding again.', 'draco-insomnis')],
            ];
            [$type, $text] = $texts[$result] ?? ['error', __('That is not possible for this finding now (or it was already done).', 'draco-insomnis')];
            Brand::notice($type, $text);
        } elseif ($result === 'pqc') {
            Brand::notice('success', __('Quantum readiness checked.', 'draco-insomnis'));
        } elseif ($result === 'csp') {
            Brand::notice('success', ThirdParties::cspOn() ? __('Reports are on: visitors\' browsers will report sites that are not on the list. Nothing is blocked.', 'draco-insomnis') : __('Reports are off.', 'draco-insomnis'));
        } elseif (str_starts_with($result, 't_')) {
            if (str_starts_with($result, 't_trusted_')) {
                $n = (int) substr($result, 10);
                /* translators: %d: number of files */
                Brand::notice('success', sprintf(__('Theme trusted. Files marked as expected: %d. Draco keeps watching it: a change without a new version is still a finding.', 'draco-insomnis'), $n));
            } elseif ($result === 't_untrusted') {
                Brand::notice('success', __('The theme is no longer trusted. Its files stay marked as expected until they change.', 'draco-insomnis'));
            } else {
                Brand::notice('error', __('That theme cannot be trusted: only a theme the last scan found not to be on wordpress.org can.', 'draco-insomnis'));
            }
        } elseif (str_starts_with($result, 'm_')) {
            self::bulkNotice($result);
        } elseif (str_starts_with($result, 'g_')) {
            self::requestNotice($result);
        } elseif (str_starts_with($result, 'up_')) {
            $texts = [
                'up_' . UploadsGuard::OK => ['success', __('Checked: the server refuses PHP files in the media folder.', 'draco-insomnis')],
                'up_' . UploadsGuard::OFF => ['success', __('PHP files in the media folder are no longer refused. The .htaccess is back as it was.', 'draco-insomnis')],
                'up_' . UploadsGuard::NO_WRITE => ['error', __('Draco cannot write the .htaccess of the media folder.', 'draco-insomnis')],
                'up_' . UploadsGuard::NOT_EFFECTIVE => ['warning', __('This server does not read .htaccess files (nginx?): ask your hosting to refuse PHP in wp-content/uploads. Nothing was changed.', 'draco-insomnis')],
                'up_' . UploadsGuard::SITE_DOWN => ['error', __('The home page stopped answering after the change, so it was undone.', 'draco-insomnis')],
                'up_' . UploadsGuard::MEDIA_DOWN => ['error', __('A picture of the site stopped loading after the change, so it was undone.', 'draco-insomnis')],
            ];
            [$type, $text] = $texts[$result] ?? ['error', __('Nothing changed.', 'draco-insomnis')];
            Brand::notice($type, $text);
        } elseif (str_starts_with($result, 'b_') || str_starts_with($result, 'u_')) {
            self::blockNotice($result);
        } elseif (str_starts_with($result, 'd_')) {
            self::deleteNotice($result);
        } elseif (str_starts_with($result, 'a_')) {
            $texts = [
                'a_on' => ['success', __('Automatic block is on: after each scan, a new PHP file in uploads that looks like a known web shell is blocked by itself.', 'draco-insomnis')],
                'a_off' => ['success', __('Automatic block is off.', 'draco-insomnis')],
                'a_' . Confirm::SENT => ['warning', __('A code was sent to your e-mail. Type it under the switch to turn automatic block on.', 'draco-insomnis')],
                'a_' . Confirm::WRONG => ['error', __('That code is not right. Try again.', 'draco-insomnis')],
                'a_' . Confirm::EXPIRED => ['error', __('The code expired or was tried too many times. Switch it on again for a new one.', 'draco-insomnis')],
                'a_' . Confirm::NOT_SENT => ['error', __('The code could not be sent. Check Site mail (SMTP).', 'draco-insomnis')],
            ];
            [$type, $text] = $texts[$result] ?? ['error', __('Nothing changed.', 'draco-insomnis')];
            Brand::notice($type, $text);
        }
    }

    /** «Ask another administrator before what cannot be undone» (docs/adr/0004): off by default. */
    private static function twoAdminsSwitch(): void
    {
        $admins = Requests::admins();
        echo '<div id="draco-two-admins" class="draco-switch-group">';
        $help = __('Deleting a file for good, removing someone\'s administrator rights and switching this off wait until another administrator approves them in this screen. They get an e-mail; a request is gone after 24 hours.', 'draco-insomnis');
        if ($admins < 2) {
            $help .= ' ' . (Requests::on() ? __('The site has one administrator now, so this does not apply.', 'draco-insomnis') : __('Needs at least two administrators.', 'draco-insomnis'));
        }
        Brand::toggle('two_admins', Requests::on(), __('Ask another administrator before what cannot be undone', 'draco-insomnis'), $help);
        echo '</div>';
    }

    /** What waits for another administrator, with Approve / Reject (or Withdraw for the one who asked). */
    private static function requestsCard(string $result): void
    {
        $all = Requests::all();
        if ($all === []) {
            return;
        }
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- display only: which request waits for its code
        $waiting = in_array($result, ['g_' . Confirm::SENT, 'g_' . Confirm::WRONG], true) ? sanitize_key((string) ($_GET['entry'] ?? '')) : '';
        $me = get_current_user_id();
        echo '<div id="draco-requests"></div>';
        Brand::card('groups', __('Waiting for another administrator', 'draco-insomnis'), __('Each of these runs only when an administrator other than the one who asked approves it. If you do not know why it was asked, reject it.', 'draco-insomnis'), '', 'warn');
        echo '<div class="draco-table-wrap"><table class="widefat striped draco-table"><thead><tr><th>' . esc_html__('Date (UTC)', 'draco-insomnis') . '</th><th>' . esc_html__('Asked by', 'draco-insomnis') . '</th><th>' . esc_html__('What', 'draco-insomnis') . '</th><th>' . esc_html__('Action', 'draco-insomnis') . '</th></tr></thead><tbody>';
        foreach ($all as $id => $r) {
            $who = get_userdata((int) $r['by']);
            $own = (int) $r['by'] === $me;
            $hidden = '<input type="hidden" name="request" value="' . esc_attr((string) $id) . '">';
            $cell = self::form('withdraw') . $hidden . '<button type="submit" class="button button-small">' . esc_html($own ? __('Withdraw', 'draco-insomnis') : __('Reject', 'draco-insomnis')) . '</button></form>';
            if (!$own) {
                $code = $waiting === (string) $id ? '<input type="text" name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" size="7" required autocomplete="one-time-code" placeholder="' . esc_attr__('Code', 'draco-insomnis') . '" style="margin-right:4px"> ' : '';
                $cell = self::form('approve') . $hidden . $code . '<button type="submit" class="button button-small button-primary"' . Brand::ask(__('It runs now and cannot be undone. Approve it?', 'draco-insomnis')) . '>' . esc_html__('Approve', 'draco-insomnis') . '</button></form> ' . $cell;
            }
            // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- every part escaped here; form() escapes its own
            echo '<tr><td>' . esc_html(gmdate('Y-m-d H:i', (int) $r['at'])) . '</td><td>' . esc_html($who instanceof \WP_User ? (string) $who->display_name : '#' . (int) $r['by']) . '</td><td>' . esc_html(Requests::actionLabel((string) $r['action']) . ((string) $r['label'] !== '' ? ' · ' . (string) $r['label'] : '')) . '</td><td>' . $cell . '</td></tr>';
        }
        echo '</tbody></table></div>';
        Brand::cardEnd();
    }

    private static function requestNotice(string $result): void
    {
        $code = substr($result, 2);
        $texts = [
            Requests::REQUESTED => ['warning', __('Another administrator has to approve this: they got an e-mail. It waits below, under «Waiting for another administrator», for 24 hours.', 'draco-insomnis')],
            Requests::APPROVED => ['success', __('Approved and done. Both names are in Draco\'s log.', 'draco-insomnis')],
            Requests::FAILED => ['error', __('Approved, but it could not be done (the file, the account or the setting changed in between). Look at the list again.', 'draco-insomnis')],
            Requests::WITHDRAWN => ['success', __('The request was taken back. Nothing was done.', 'draco-insomnis')],
            Approval::OWN => ['error', __('You asked for it: another administrator has to approve it.', 'draco-insomnis')],
            Approval::GONE => ['error', __('That request is no longer there (approved, rejected or more than a day old).', 'draco-insomnis')],
            Approval::DUPLICATE => ['warning', __('This was already asked for and is waiting for another administrator.', 'draco-insomnis')],
            Confirm::SENT => ['warning', __('A code was sent to your e-mail. Type it next to the request to approve it.', 'draco-insomnis')],
            Confirm::WRONG => ['error', __('That code is not right. Try again.', 'draco-insomnis')],
            Confirm::EXPIRED => ['error', __('The code expired or was tried too many times. Press «Approve» again for a new one.', 'draco-insomnis')],
            Confirm::NOT_SENT => ['error', __('The code could not be sent. Check Site mail (SMTP).', 'draco-insomnis')],
            'on' => ['success', __('From now on, what cannot be undone waits for another administrator.', 'draco-insomnis')],
            'off' => ['success', __('Another administrator is no longer asked.', 'draco-insomnis')],
            'one_admin' => ['error', __('The site has only one administrator: there is nobody else to ask.', 'draco-insomnis')],
        ];
        [$type, $text] = $texts[$code] ?? ['error', __('Nothing changed.', 'draco-insomnis')];
        Brand::notice($type, $text);
    }

    /** Automatic block (docs/adr/0002): off by default; switching it on asks for the e-mail code when Draco's MFA applies. */
    private static function autoBlockSwitch(string $result): void
    {
        $waiting = in_array($result, ['a_' . Confirm::SENT, 'a_' . Confirm::WRONG], true);
        echo '<div id="draco-autoblock" class="draco-switch-group">';
        Brand::toggle('autoblock', AutoBlock::enabled() || $waiting, __('Block known web shells by themselves', 'draco-insomnis'), __('After each scan, a new PHP file in the media folder that looks like a known back door (a «web shell») is blocked from the web at once, without waiting for you. It is not moved or deleted, and you can lift the block from Findings. Off unless you switch it on; switching it on may ask for a code by e-mail.', 'draco-insomnis'));
        if ($waiting) {
            echo '<p><input type="text" name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" size="7" required autocomplete="one-time-code" placeholder="' . esc_attr__('Code', 'draco-insomnis') . '" aria-label="' . esc_attr__('the code sent to your e-mail', 'draco-insomnis') . '"> ' . esc_html__('the code sent to your e-mail', 'draco-insomnis') . '</p>';
        }
        echo '</div>';
    }

    /**
     * Switch off and on again: administrator rights, a plugin, a scheduled task (docs/adr/0004).
     *
     * @param list<string> $allowed
     */
    private static function switchButtons(array $allowed, int $id, string $key): string
    {
        $out = '';
        $labels = [
            Remediation::REVOKE_ADMIN => [__('Remove administrator rights', 'draco-insomnis'), __('The account keeps its posts and its login, but loses every role and is logged out everywhere. Its roles are kept, so you can give them back. Remove its rights?', 'draco-insomnis')],
            Remediation::RESTORE_ADMIN => [__('Give the rights back', 'draco-insomnis'), __('The account gets back the roles it had. Give them back?', 'draco-insomnis')],
            Remediation::DEACTIVATE_PLUGIN => [__('Deactivate', 'draco-insomnis'), __('The plugin stops running; its own deactivation code is not run. Its files stay where they are, so you can activate it again. Deactivate it?', 'draco-insomnis')],
            Remediation::ACTIVATE_PLUGIN => [__('Activate again', 'draco-insomnis'), __('The plugin runs again. Activate it?', 'draco-insomnis')],
            Remediation::UNSCHEDULE => [__('Unschedule', 'draco-insomnis'), __('Every run of this task is taken off the schedule and kept, so you can schedule it again. If the task belongs to a plugin you use (backups, newsletters, shop e-mails), that work stops until then. Unschedule it?', 'draco-insomnis')],
            Remediation::RESCHEDULE => [__('Schedule again', 'draco-insomnis'), __('The task goes back on the schedule as it was. Schedule it again?', 'draco-insomnis')],
        ];
        foreach ($labels as $action => [$label, $question]) {
            if (!in_array($action, $allowed, true)) {
                continue;
            }
            // Not offered where it would be refused anyway: your own account, the last administrator, Draco itself.
            if ($action === Remediation::REVOKE_ADMIN && Switches::canRevoke($key, get_current_user_id()) !== Switches::OK) {
                continue;
            }
            if ($action === Remediation::DEACTIVATE_PLUGIN && Switches::protectedPlugin($key)) {
                continue;
            }
            $out .= self::button($action, $id, $label, $question) . ' ';
        }

        return $out;
    }

    /** What Guardia switched off, with the button that switches it on again. */
    private static function switchedOffCard(): void
    {
        Store::ensure();
        $rows = Store::switchedOff();
        if ($rows === []) {
            return;
        }
        $kinds = self::kinds();
        $states = [Remediation::REVOKED => __('Rights removed', 'draco-insomnis'), Remediation::DEACTIVATED => __('Deactivated', 'draco-insomnis'), Remediation::UNSCHEDULED => __('Unscheduled', 'draco-insomnis'), Remediation::FIXED => __('Fixed', 'draco-insomnis'), Remediation::BLOCKED => __('Blocked', 'draco-insomnis')];
        echo '<div id="draco-switched"></div>';
        Brand::card('controls-pause', __('Switched off by Vigía', 'draco-insomnis'), __('Administrators without their rights, plugins deactivated and tasks taken off the schedule from this screen. Nothing was deleted: each one can be switched on again.', 'draco-insomnis') . ' ' . __('What the site showed to the web and was blocked or fixed is listed here too, with its undo.', 'draco-insomnis'));
        $form = 'draco-bulk-switched';
        $choices = self::tableChoices($rows);
        $boxes = $choices !== [];
        if ($boxes) {
            self::bulkBar($form, $choices);
        }
        echo '<div class="draco-table-wrap"><table class="widefat striped draco-table"><thead><tr>' . ($boxes ? self::bulkHeadCell($form) : '') . '<th>' . esc_html__('Date (UTC)', 'draco-insomnis') . '</th><th>' . esc_html__('Type', 'draco-insomnis') . '</th><th>' . esc_html__('Item', 'draco-insomnis') . '</th><th>' . esc_html__('Action', 'draco-insomnis') . '</th></tr></thead><tbody>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- bulkHeadCell escapes
        foreach ($rows as $r) {
            // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- bulkCell, bulkBox and bulkHeadCell escape; every other part is escaped here
            echo '<tr>' . ($boxes ? self::bulkCell($form, $r, self::bulkable($r)) : '') . '<td>' . esc_html(substr((string) $r['remediated_at'], 0, 16)) . '</td><td>' . esc_html($kinds[(string) $r['kind']] ?? (string) $r['kind']) . '</td><td><code>' . esc_html((string) ($r['label'] !== '' ? $r['label'] : $r['item_key'])) . '</code></td><td>'
                . Brand::pill($states[(string) $r['remediation']] ?? (string) $r['remediation'], 'warn') . ' ' . self::actionCell($r) . '</td></tr>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- pill and actionCell escape
        }
        echo '</tbody>' . ($boxes ? '<tfoot><tr>' . self::bulkHeadCell($form) . '<td colspan="4"></td></tr></tfoot>' : '') . '</table></div>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- bulkHeadCell escapes
        if ($boxes) {
            self::bulkBarBottom($form, $choices);
        }
        Brand::cardEnd();
    }

    private static function switchNotice(string $result): void
    {
        $code = substr($result, 2);
        $texts = [
            Switches::OK => __('Done. It is listed under «Switched off by Vigía» until it is switched on again.', 'draco-insomnis'),
            Switches::OWN => __('You cannot remove your own administrator rights from here.', 'draco-insomnis'),
            Switches::LAST => __('This is the last administrator: removing its rights would leave the site without one.', 'draco-insomnis'),
            Switches::MULTISITE => __('On a multisite network this is done from the network screens.', 'draco-insomnis'),
            Switches::PROTECTED => __('Draco cannot deactivate itself, nor the plugin it is part of.', 'draco-insomnis'),
            Switches::FAILED => __('WordPress refused it. Nothing changed.', 'draco-insomnis'),
            Quarantine::NOT_ALLOWED => __('That is not possible for this finding now (or it was already done).', 'draco-insomnis'),
            Quarantine::BUSY => __('Another administrator is acting on this right now. Look at the list again.', 'draco-insomnis'),
            Quarantine::MISSING => __('It is no longer there.', 'draco-insomnis'),
        ];
        Brand::notice($code === Switches::OK ? 'success' : 'error', $texts[$code] ?? __('Nothing changed.', 'draco-insomnis'));
    }

    /** @param list<string> $allowed */
    private static function exposureButtons(array $allowed, int $id, string $fp, string $key = ''): string
    {
        $readmes = Exposure::checkOf($fp) === Exposure::README && Exposure::pluginReadme($key);
        $check = Exposure::checkOf($fp);
        $fixes = [
            Exposure::LISTING => __('Draco adds «Options -Indexes» to its section of .htaccess, so folders without an index page no longer list their files, and checks it by asking again. Fix it?', 'draco-insomnis'),
            Exposure::USERS => __('Draco switches on «Hide the list of user names» (and the firewall, in log-only mode, if it was off: that option lives in it), then checks it by asking again. Fix it?', 'draco-insomnis'),
            Exposure::VERSION => __('Draco switches on «Hide versions»: generator tags, version numbers in style and script addresses and the X-Powered-By header leave the public pages. Fix it?', 'draco-insomnis'),
        ];
        $out = '';
        if (in_array(Remediation::BLOCK, $allowed, true)) {
            $out .= self::button(Remediation::BLOCK, $id, __('Block access', 'draco-insomnis'), $readmes
                ? __('Draco adds one rule to its section of .htaccess for the readme and changelog files of every plugin and theme, and asks for this one again: the rule stays only if it is no longer readable. The files stay where they are. Block them?', 'draco-insomnis')
                : __('Draco adds a rule for this path to its section of .htaccess and asks for it again: the rule stays only if it is no longer readable. The file stays where it is. Block it?', 'draco-insomnis')) . ' ';
        }
        if (in_array(Remediation::UNBLOCK, $allowed, true)) {
            $out .= self::button(Remediation::UNBLOCK, $id, __('Lift the block', 'draco-insomnis'), __('It can be read from the web again. Lift the block?', 'draco-insomnis')) . ' ';
        }
        if (in_array(Remediation::QUARANTINE, $allowed, true)) {
            $out .= self::button(Remediation::QUARANTINE, $id, __('Move to quarantine', 'draco-insomnis'), __('The copy leaves the web folder and can no longer be downloaded. You can put it back from Quarantine. Move it?', 'draco-insomnis')) . ' ';
        }
        if (in_array(Remediation::FIX, $allowed, true) && isset($fixes[$check])) {
            $out .= self::button(Remediation::FIX, $id, __('Fix', 'draco-insomnis'), $fixes[$check]) . ' ';
        }
        if (in_array(Remediation::UNFIX, $allowed, true)) {
            $out .= self::button(Remediation::UNFIX, $id, __('Undo the fix', 'draco-insomnis'), __('The setting or rule goes back to what it was before the fix. Undo it?', 'draco-insomnis')) . ' ';
        }

        return $out;
    }

    /**
     * «This is expected» / «No longer expected» (docs/adr/0006).
     *
     * @param list<string> $accept
     */
    private static function acceptButtons(array $accept, int $id, string $rem): string
    {
        $out = $rem === Remediation::ACCEPTED ? Brand::pill(__('Expected', 'draco-insomnis'), 'off') . ' ' : '';
        if (in_array(Remediation::ACCEPT, $accept, true)) {
            $out .= self::button(Remediation::ACCEPT, $id, __('This is expected', 'draco-insomnis'), __('You know this is legitimate (your hosting, a plugin, an administrator you made): it stops counting in the security posture and stays in the history. If it changes or comes back, it is a finding again. Mark it as expected?', 'draco-insomnis')) . ' ';
        }
        if (in_array(Remediation::UNACCEPT, $accept, true)) {
            $out .= self::button(Remediation::UNACCEPT, $id, __('No longer expected', 'draco-insomnis'), __('It counts as a finding again. Go on?', 'draco-insomnis')) . ' ';
        }

        return $out;
    }

    private static function isExposure(int $itemId): bool
    {
        $item = Store::item($itemId);

        return $item !== null && (string) $item['kind'] === Diff::EXPOSURE;
    }

    private static function exposureNotice(string $result): void
    {
        $code = substr($result, 2);
        $texts = [
            ExposureFix::OK => ['success', __('Done, and checked by asking again: it is no longer seen from the web. It can be undone from the same row.', 'draco-insomnis')],
            ExposureFix::STILL => ['error', __('The setting did not stop it (something else answers that request, such as a cache or another plugin), so it was put back as it was.', 'draco-insomnis')],
            Block::NOT_EFFECTIVE => ['error', __('The rule did not stop it: this server does not read .htaccess (nginx) or something answers before it, so it was undone. On nginx, add to the site\'s configuration: location ~ /\.(env|git) { deny all; } and, for a copy, a deny for its exact path.', 'draco-insomnis')],
            Block::NO_HTACCESS => ['error', __('Draco cannot write the .htaccess file next to wp-config.php. Nothing changed.', 'draco-insomnis')],
            Block::SITE_DOWN => ['error', __('After writing the .htaccess the home page stopped answering, so the previous one was put back at once. Nothing changed.', 'draco-insomnis')],
            Block::UNSUPPORTED => ['error', __('Draco does not write a rule for this path (an unusual name). Nothing changed.', 'draco-insomnis')],
            Quarantine::NOT_ALLOWED => ['error', __('That is not possible for this finding now (or it was already done).', 'draco-insomnis')],
            Quarantine::BUSY => ['error', __('Another administrator is acting on this right now. Look at the list again.', 'draco-insomnis')],
        ];
        [$type, $text] = $texts[$code] ?? ['error', __('Nothing changed.', 'draco-insomnis')];
        Brand::notice($type, $text);
    }

    /** «Remove the injected code», with the fragments it takes out shown first (docs/adr/0004). */
    private static function cleanButton(int $itemId, string $key): string
    {
        $hits = DbClean::preview($key);
        if ($hits === []) {
            return '<small>' . esc_html__('No injected code there now: scan again.', 'draco-insomnis') . '</small> ';
        }
        $list = '';
        foreach ($hits as $h) {
            $text = strlen($h['fragment']) > 400 ? substr($h['fragment'], 0, 400) . '…' : $h['fragment'];
            $list .= '<li><code style="white-space:pre-wrap;word-break:break-all">' . esc_html($text) . '</code></li>';
        }

        /* translators: %d: number of fragments */
        return '<details class="draco-details"><summary>' . esc_html(sprintf(__('Fragments that will be removed: %d', 'draco-insomnis'), count($hits))) . '</summary><ul>' . $list . '</ul></details>'
            . self::button(Remediation::CLEAN_DB, $itemId, __('Remove the injected code', 'draco-insomnis'), __('Only the fragments listed are removed; the rest of the text stays as it is. The whole previous text is kept in Quarantine, so it can be put back. Remove them?', 'draco-insomnis')) . ' ';
    }

    private static function cleanNotice(string $result): void
    {
        $code = substr($result, 2);
        $texts = [
            Quarantine::OK => __('The injected code was removed. The previous text is in Quarantine, so it can be put back.', 'draco-insomnis'),
            DbClean::CHANGED => __('The code there is not the one the scan found (someone changed it since). Nothing changed: scan again and look at it first.', 'draco-insomnis'),
            DbClean::WRITE_FAILED => __('The cleaned text could not be saved. Nothing changed.', 'draco-insomnis'),
            Quarantine::NOT_ALLOWED => __('This finding cannot be cleaned (or it already was).', 'draco-insomnis'),
            Quarantine::BUSY => __('Another administrator is acting on this right now. Look at the list again.', 'draco-insomnis'),
            Quarantine::MISSING => __('That post or setting is no longer there.', 'draco-insomnis'),
            Quarantine::NO_FOLDER => __('Draco cannot write a quarantine folder on this server, so it cannot keep the previous text. Nothing changed.', 'draco-insomnis'),
            Quarantine::MOVE_FAILED => __('The previous text could not be kept in Quarantine. Nothing changed.', 'draco-insomnis'),
        ];
        Brand::notice($code === Quarantine::OK ? 'success' : 'error', $texts[$code] ?? __('Nothing changed.', 'draco-insomnis'));
    }

    /** A small form with one confirmed button acting on one item. */
    private static function button(string $do, int $itemId, string $label, string $question): string
    {
        return self::form($do) . '<input type="hidden" name="item" value="' . $itemId . '">'
            . '<button type="submit" class="button button-small"' . ($question !== '' ? Brand::ask($question, $label) : '') . '>' . esc_html($label) . '</button></form>';
    }

    private static function blockNotice(string $result): void
    {
        $code = substr($result, 2);
        $lift = str_starts_with($result, 'u_');
        $texts = [
            Block::OK => $lift ? __('The block was lifted. The server may take a few seconds to notice.', 'draco-insomnis') : __('Access to the file is blocked: the server answered 403 to the check.', 'draco-insomnis'),
            Block::NOT_ALLOWED => __('This finding cannot be blocked (or it already is).', 'draco-insomnis'),
            Block::BUSY => __('Another administrator is acting on this file right now. Look at the list again.', 'draco-insomnis'),
            Block::MISSING => __('The file is no longer there.', 'draco-insomnis'),
            Block::UNSUPPORTED => __('Draco does not write a block for this path (outside the WordPress folder, or an unusual name). Use quarantine.', 'draco-insomnis'),
            Block::NO_HTACCESS => __('Draco cannot write the .htaccess file next to wp-config.php. Use quarantine.', 'draco-insomnis'),
            Block::NOT_EFFECTIVE => __('The block does not work on this server (it does not read .htaccess, or that folder has rules of its own): it was undone. Use quarantine.', 'draco-insomnis'),
            Block::SITE_DOWN => __('After writing the .htaccess the home page stopped answering, so the previous one was put back at once. Nothing is blocked.', 'draco-insomnis'),
        ];
        Brand::notice($code === Block::OK ? 'success' : 'error', $texts[$code] ?? __('Nothing changed.', 'draco-insomnis'));
    }

    /** What is in quarantine, and the button to put each file back. */
    private static function quarantineCard(): void
    {
        $rows = Quarantine::entries();
        if ($rows === []) {
            return;
        }
        $dir = Quarantine::dir(false);
        echo '<div id="draco-quarantine"></div>';
        Brand::card('lock', __('Quarantine', 'draco-insomnis'), (string) ($rows[0]['where'] ?? '') === 'outside'
            /* translators: %s: folder */
            ? sprintf(__('Files moved here cannot run: they are kept outside the web folder, in %s, with a name no server runs as PHP. Nothing is deleted by itself.', 'draco-insomnis'), $dir)
            /* translators: %s: folder */
            : sprintf(__('Files moved here cannot run: they are kept in %s, a folder closed to the web, with a name no server runs as PHP. Nothing is deleted by itself.', 'draco-insomnis'), $dir));
        $kinds = self::kinds();
        $form = 'draco-bulk-quarantine';
        $choices = array_intersect_key(self::bulkChoices(), [Remediation::RESTORE => true]);
        $boxes = true;
        self::bulkBar($form, $choices, 'bulk_restore');
        // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- bulkCell, bulkBox and bulkHeadCell escape; every other part is escaped here
        echo '<div class="draco-table-wrap"><table class="widefat striped draco-table"><thead><tr>' . self::bulkHeadCell($form) . '<th>' . esc_html__('Date (UTC)', 'draco-insomnis') . '</th><th>' . esc_html__('Type', 'draco-insomnis') . '</th><th>' . esc_html__('Item', 'draco-insomnis') . '</th><th>' . esc_html__('Size', 'draco-insomnis') . '</th><th>SHA-256</th><th>' . esc_html__('Action', 'draco-insomnis') . '</th></tr></thead><tbody>';
        $warn = __('The file goes back where it was and can run again. Put it back?', 'draco-insomnis');
        $warnDb = __('The previous text goes back, with the code that was removed from it. Put it back?', 'draco-insomnis');
        $user = wp_get_current_user();
        $askCode = Package::needsCode($user);
        // phpcs:disable WordPress.Security.NonceVerification.Recommended -- display only: which entry waits for its code
        $waiting = in_array(sanitize_key((string) ($_GET['result'] ?? '')), ['d_' . Package::CODE_SENT, 'd_' . Package::CODE_WRONG], true) ? (string) preg_replace('/[^0-9a-f-]/', '', (string) wp_unslash($_GET['entry'] ?? '')) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- reduced to digits, hex and dashes
        // phpcs:enable
        foreach ($rows as $r) {
            $name = (string) $r['name'];
            $got = Package::downloaded($name, (int) $user->ID);
            $delete = self::form(Remediation::DELETE) . '<input type="hidden" name="entry" value="' . esc_attr($name) . '">';
            if ($waiting === $name) {
                $delete .= '<input type="text" name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" size="7" required autocomplete="one-time-code" placeholder="' . esc_attr__('Code', 'draco-insomnis') . '" style="margin-right:4px"> '
                    . '<button type="submit" class="button button-small button-link-delete">' . esc_html__('Confirm the deletion', 'draco-insomnis') . '</button></form>';
            } else {
                $question = $askCode
                    ? __('Draco will send a code to your e-mail; type it here to delete the file for good. Go on?', 'draco-insomnis')
                    : __('The file is deleted for good: only the copy you downloaded will be left. Delete it?', 'draco-insomnis');
                $delete .= '<button type="submit" class="button button-small button-link-delete"' . ($got ? Brand::ask($question) :' disabled title="' . esc_attr__('Download the copy first.', 'draco-insomnis') . '"') . '>' . esc_html__('Delete for good', 'draco-insomnis') . '</button></form>';
            }
            // phpcs:disable WordPress.Security.EscapeOutput.OutputNotEscaped -- every part escaped here; form() escapes its own
            echo '<tr>' . self::bulkBox($form, 'entries[]', $name, (string) $r['key']) . '<td>' . esc_html(substr((string) $r['at'], 0, 16)) . '</td><td>' . esc_html($kinds[(string) $r['kind']] ?? (string) $r['kind']) . '</td><td><code>' . esc_html((string) $r['key']) . '</code></td><td>' . esc_html(size_format((int) $r['size'])) . '</td><td><code title="' . esc_attr((string) $r['sha256']) . '">' . esc_html(substr((string) $r['sha256'], 0, 12)) . '…</code></td><td>'
                . self::form(Remediation::RESTORE) . '<input type="hidden" name="entry" value="' . esc_attr($name) . '">'
                . '<button type="submit" class="button button-small"' . Brand::ask((string) $r['kind'] === Diff::DB ? $warnDb : $warn) . '>' . esc_html__('Put back', 'draco-insomnis') . '</button></form> '
                . '<a class="button button-small" href="' . esc_url(Package::url($name)) . '">' . esc_html__('Download a copy', 'draco-insomnis') . '</a> '
                . $delete . '</td></tr>';
            // phpcs:enable
        }
        echo '</tbody>' . ($boxes ? '<tfoot><tr>' . self::bulkHeadCell($form) . '<td colspan="6"></td></tr></tfoot>' : '') . '</table></div>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- bulkHeadCell escapes
        if ($boxes) {
            self::bulkBarBottom($form, $choices);
        }
        echo '<p class="description">' . esc_html__('To delete a file for good, download its copy first (a ZIP with the file, its history and the SHA-256 of everything in it). Draco keeps a note of what was deleted, when and by whom.', 'draco-insomnis') . '</p>';
        Brand::cardEnd();
    }

    private static function deleteNotice(string $result): void
    {
        $code = substr($result, 2);
        $texts = [
            Quarantine::OK => [__('The file was deleted for good. Keep the copy you downloaded.', 'draco-insomnis'), 'success'],
            Package::CODE_SENT => [__('A code was sent to your e-mail. Type it next to the file to delete it for good.', 'draco-insomnis'), 'warning'],
            Package::CODE_WRONG => [__('That code is not right. Try again.', 'draco-insomnis'), 'error'],
            Package::CODE_EXPIRED => [__('The code expired or was tried too many times. Press «Delete for good» again for a new one.', 'draco-insomnis'), 'error'],
            Package::NOT_DOWNLOADED => [__('Download the copy first: a file is only deleted after you have it.', 'draco-insomnis'), 'error'],
            Quarantine::MISSING => [__('That file is no longer in quarantine.', 'draco-insomnis'), 'error'],
            Quarantine::BUSY => [__('Another administrator is acting on this file right now. Look at the list again.', 'draco-insomnis'), 'error'],
            Quarantine::CHANGED => [__('The quarantined file is not the one that was moved (its SHA-256 differs): it is not deleted.', 'draco-insomnis'), 'error'],
            Quarantine::MOVE_FAILED => [__('The file could not be deleted (or the code could not be sent). Nothing changed.', 'draco-insomnis'), 'error'],
        ];
        [$text, $type] = $texts[$code] ?? [__('Nothing changed.', 'draco-insomnis'), 'error'];
        Brand::notice($type, $text);
    }

    private static function remediationNotice(string $result): void
    {
        $code = substr($result, 2);
        $restore = str_starts_with($result, 'r_');
        $core = str_starts_with($result, 'c_') || str_starts_with($result, 'p_');
        $texts = [
            Quarantine::OK => $restore ? __('The file is back where it was.', 'draco-insomnis') : ($core ? __('The official copy is in place, checked against wordpress.org. The modified file is in Quarantine.', 'draco-insomnis') : __('The file is in quarantine: it can no longer run.', 'draco-insomnis')),
            CoreReplace::NO_SUMS => __('There are no official checksums for this WordPress version and language, so Draco cannot tell which copy is the right one. Nothing changed.', 'draco-insomnis'),
            CoreReplace::NOT_OFFICIAL => __('What wordpress.org sent does not match the official checksum for this file, so it was not used. Nothing changed.', 'draco-insomnis'),
            CoreReplace::DOWNLOAD_FAILED => __('The official copy could not be downloaded from wordpress.org. Nothing changed; try again later.', 'draco-insomnis'),
            CoreReplace::WRITE_FAILED => __('The official copy could not be written, so the modified file was put back. Nothing changed.', 'draco-insomnis'),
            Quarantine::NOT_ALLOWED => __('This finding cannot be moved to quarantine (or it already is).', 'draco-insomnis'),
        ];
        if (str_starts_with($result, 'p_')) {
            $texts[PluginReplace::NO_SUMS] = __('wordpress.org has nothing to compare for the installed version of this plugin or theme, or it is no longer installed, so Draco cannot tell which copy is the right one. Nothing changed.', 'draco-insomnis');
            $texts[PluginReplace::NO_COPY] = __('This plugin publishes the fingerprints of its files, not the files one by one, so Draco cannot put this one back. Install the plugin again from its official download. Nothing changed.', 'draco-insomnis');
        }
        $texts += [
            Quarantine::BUSY => __('Another administrator is acting on this file right now. Look at the list again.', 'draco-insomnis'),
            Quarantine::MISSING => $restore ? __('That file is no longer in quarantine.', 'draco-insomnis') : __('The file is no longer there.', 'draco-insomnis'),
            Quarantine::UNSAFE => __('The path of this file leads outside its folder (a link, or an odd name): Draco does not move it.', 'draco-insomnis'),
            Quarantine::NO_FOLDER => __('Draco cannot write a quarantine folder on this server, neither outside the web folder nor in uploads.', 'draco-insomnis'),
            Quarantine::MOVE_FAILED => __('The file could not be moved. Nothing changed.', 'draco-insomnis'),
            Quarantine::CHANGED => __('The quarantined file is not the one that was moved (its SHA-256 differs): it is not put back.', 'draco-insomnis'),
            Quarantine::TAKEN => __('Something else is there now (another file at that path, or the text was edited after the cleaning): it is not overwritten. Look at it first.', 'draco-insomnis'),
        ];
        Brand::notice($code === Quarantine::OK ? 'success' : 'error', $texts[$code] ?? __('Nothing changed.', 'draco-insomnis'));
    }

    /** Known vulnerabilities of what is installed: switch, what is sent, and the findings. */
    private static function advisoriesCard(): void
    {
        $on = Advisories\Advisories::enabled();
        $res = Advisories\Advisories::result();
        echo '<div id="draco-advisories"></div>';
        $source = Advisories\Advisories::source();
        Brand::card('shield', __('Known vulnerabilities', 'draco-insomnis'), __('Compares the installed plugins, themes and WordPress with a database of known WordPress vulnerabilities, twice a day. The installed versions are always compared on this server.', 'draco-insomnis'), Brand::pill(Brand::stateLabel($on ? 'on' : 'off'), $on ? 'on' : 'off'));
        echo self::form('advisories'); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
        Brand::toggle('advisories', $on, __('Check installed software against known vulnerabilities', 'draco-insomnis'), __('Inactive plugins are checked too: their files are still on the server.', 'draco-insomnis'));
        Brand::modes('advisories_source', $source, [
            Advisories\Advisories::SOURCE_OPNV => [__('Wordfence Intelligence, through OPNV', 'draco-insomnis'), __('The whole list (about 3 MB) is downloaded from api.opnv.systems and searched here. Nothing about this site is sent, not even the names of its plugins.', 'draco-insomnis'), 'database'],
            Advisories\Advisories::SOURCE_WPV => [__('WPVulnerability', 'draco-insomnis'), __('Asked one plugin at a time: the names of the plugins and themes and the WordPress version are sent. Data under CC0.', 'draco-insomnis'), 'cloud'],
            Advisories\Advisories::SOURCE_BOTH => [__('Both', 'draco-insomnis'), __('The Wordfence list is searched here and WPVulnerability is asked too (it receives the names of the plugins and themes and the WordPress version). Findings are joined: the same vulnerability is shown once.', 'draco-insomnis'), 'networking'],
        ], 'draco-modes--stack');
        submit_button(__('Save', 'draco-insomnis'), 'secondary', 'submit', false);
        echo '</form>';
        if ($on && $source !== Advisories\Advisories::SOURCE_WPV && Advisories\OpnvIndex::stale()) {
            echo '<p class="draco-callout is-warn"><span class="dashicons dashicons-warning" aria-hidden="true"></span><span>' . esc_html(sprintf(
                /* translators: %s: date */
                __('The vulnerability list has not been updated since %s: OPNV may be out of reach. Checks go on with the last copy.', 'draco-insomnis'),
                gmdate('Y-m-d', Advisories\OpnvIndex::state()['at'])
            )) . '</span></p>';
        }
        if ($on && $res !== null) {
            /* translators: 1: date and time (UTC), 2: number of plugins and themes checked */
            echo '<p class="description" style="margin-top:10px">' . esc_html(sprintf(__('Last check: %1$s UTC · %2$d plugins, themes and WordPress checked', 'draco-insomnis'), gmdate('Y-m-d H:i', (int) $res['at']), (int) $res['checked']));
            if ((int) $res['pending'] > 0) {
                /* translators: %d: number still to check */
                echo ' · ' . esc_html(sprintf(__('%d still to check: they follow on the next round.', 'draco-insomnis'), (int) $res['pending']));
            }
            echo ' ' . self::form('advisories_now'); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
            submit_button(__('Check now', 'draco-insomnis'), 'link', 'submit', false);
            echo '</form></p>';
            $kinds = ['core' => 'WordPress', 'plugin' => __('Plugin', 'draco-insomnis'), 'theme' => __('Theme', 'draco-insomnis')];
            echo '<div class="draco-table-wrap"><table class="widefat striped draco-table"><thead><tr><th>' . esc_html__('Level', 'draco-insomnis') . '</th><th>' . esc_html__('Item', 'draco-insomnis') . '</th><th>' . esc_html__('Vulnerability', 'draco-insomnis') . '</th><th>' . esc_html__('Fix', 'draco-insomnis') . '</th></tr></thead><tbody>';
            foreach ((array) $res['items'] as $f) {
                $what = (string) $f['uuid'] === Advisories\Advisories::CLOSED . '|' . (string) $f['slug']
                    ? __('Closed on WordPress.org: it gets no updates, often for security reasons.', 'draco-insomnis') . ((string) $f['title'] !== '' ? ' (' . (string) $f['title'] . ')' : '')
                    : (string) $f['title'];
                $cve = (array) $f['cve'] !== [] ? ' · ' . implode(', ', (array) $f['cve']) : '';
                $link = (string) $f['link'] !== '' ? ' <a href="' . esc_url((string) $f['link']) . '" target="_blank" rel="noopener">' . esc_html__('details', 'draco-insomnis') . '</a>' : '';
                // With both sources, say where each finding comes from.
                if (($res['source'] ?? '') === Advisories\Advisories::SOURCE_BOTH && (string) ($f['via'] ?? '') !== '') {
                    $link .= ' <small>· ' . esc_html((string) $f['via'] === Advisories\Advisories::SOURCE_OPNV ? 'Wordfence' : 'WPVulnerability') . '</small>';
                }
                /* translators: %s: version */
                $fix = (string) $f['fixed'] !== '' ? sprintf(__('Update to %s or later', 'draco-insomnis'), (string) $f['fixed']) : __('No fix listed', 'draco-insomnis');
                $level = self::severityPill((string) $f['severity']) . ((bool) $f['unauth'] ? '<br><small>' . esc_html__('without logging in', 'draco-insomnis') . '</small>' : '');
                echo '<tr><td>' . wp_kses_post($level) . '</td>'
                    . '<td>' . esc_html(($kinds[(string) $f['type']] ?? '') . ' · ' . (string) $f['name'] . ' ' . (string) $f['version']) . (!(bool) $f['active'] ? ' <small>(' . esc_html__('inactive', 'draco-insomnis') . ')</small>' : '') . '</td>'
                    . '<td>' . esc_html($what . $cve) . $link . '</td><td>' . esc_html($fix) . '</td></tr>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- pill and link escape
            }
            if ((array) $res['items'] === []) {
                Brand::emptyRow(4, __('No known vulnerabilities in what is installed.', 'draco-insomnis'));
            }
            echo '</tbody></table></div>';
            self::shieldSection();
            // The data licence asks for the link to each record (the «details» links) and these notices.
            if (in_array($res['source'] ?? '', [Advisories\Advisories::SOURCE_OPNV, Advisories\Advisories::SOURCE_BOTH], true)) {
                echo '<details class="draco-advanced" style="margin-top:10px"><summary>' . esc_html__('Source and licence of the vulnerability information', 'draco-insomnis') . '</summary>';
                echo '<p class="description">' . esc_html__('Wordfence Intelligence Vulnerability Data Feed, by Defiant Inc., through the OPNV mirror.', 'draco-insomnis') . '</p>';
                foreach ((array) ($res['notices'] ?? []) as $n) {
                    echo '<p class="description"><strong>' . esc_html((string) ($n['notice'] ?? '')) . '</strong> ' . esc_html((string) ($n['license'] ?? ''))
                        . ((string) ($n['license_url'] ?? '') !== '' ? ' <a href="' . esc_url((string) $n['license_url']) . '" target="_blank" rel="noopener">' . esc_html__('Licence', 'draco-insomnis') . '</a>' : '') . '</p>';
                }
                echo '</details>';
            }
        }
        Brand::cardEnd();
    }

    /** The plugin shield (docs/adr/0010): the switch, and each shielded plugin with its mode. */
    private static function shieldSection(): void
    {
        $on = get_option(\DracoInsomnis\Firewall\PluginShield::OPTION_ENABLED, 'yes') === 'yes';
        $list = \DracoInsomnis\Firewall\PluginShield::shielded();
        echo '<div id="draco-vpatch" class="draco-switch-group" style="margin-top:16px">';
        echo '<h3 style="margin:0 0 6px">' . esc_html__('Plugin shield', 'draco-insomnis') . '</h3>';
        echo self::form('vpatch'); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
        Brand::toggle('vpatch', $on, __('Shield plugins with a known vulnerability until they are updated', 'draco-insomnis'), __('While an active plugin has a known flaw that works without logging in, visitors who are not logged in cannot use what that plugin offers them: its forms, bookings, search or buttons may stop working until you update it. Critical and high flaws are blocked, medium ones only recorded. On by default; for a plugin your visitors need, choose «Record only» below and update it soon.', 'draco-insomnis'));
        submit_button(__('Save', 'draco-insomnis'), 'secondary', 'submit', false);
        echo '</form>';
        if ($on && $list !== []) {
            $modes = [
                \DracoInsomnis\Firewall\PluginShield::BLOCK => __('Block', 'draco-insomnis'),
                \DracoInsomnis\Firewall\PluginShield::LOG => __('Record only', 'draco-insomnis'),
                \DracoInsomnis\Firewall\PluginShield::OFF => __('Off', 'draco-insomnis'),
            ];
            $form = 'draco-bulk-vpatch';
            $choices = [
                'auto' => [__('Automatic', 'draco-insomnis'), __('The marked plugins go back to the shield\'s own choice: critical and high vulnerabilities blocked, medium ones recorded.', 'draco-insomnis')],
                \DracoInsomnis\Firewall\PluginShield::BLOCK => [__('Block', 'draco-insomnis'), __('Visitors who are not logged in cannot reach the marked plugins\' actions, routes and files until they are updated.', 'draco-insomnis')],
                \DracoInsomnis\Firewall\PluginShield::LOG => [__('Record only', 'draco-insomnis'), __('What would be blocked for the marked plugins is only recorded.', 'draco-insomnis')],
                \DracoInsomnis\Firewall\PluginShield::OFF => [__('Off', 'draco-insomnis'), __('The shield stops covering the marked plugins until you change it again or they are updated.', 'draco-insomnis')],
            ];
            echo '<div style="margin-top:10px"></div>';
            self::bulkBar($form, $choices, 'bulk_vpatch');
            $boxes = true;
            echo '<div class="draco-table-wrap"><table class="widefat striped draco-table"><thead><tr>' . self::bulkHeadCell($form) . '<th>' . esc_html__('Plugin', 'draco-insomnis') . '</th><th>' . esc_html__('Shield', 'draco-insomnis') . '</th><th>' . esc_html__('Change', 'draco-insomnis') . '</th></tr></thead><tbody>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- bulkHeadCell escapes
            foreach ($list as $slug => $s) {
                $mode = (string) $s['mode'];
                $state = $mode === \DracoInsomnis\Firewall\PluginShield::BLOCK ? 'on' : ($mode === \DracoInsomnis\Firewall\PluginShield::LOG ? 'log' : 'off');
                $note = (string) ($s['folder'] ?? '') === 'not_effective' ? '<br><small>' . esc_html__('This server does not read .htaccess in the plugin\'s folder: its PHP files opened directly are not covered.', 'draco-insomnis') . '</small>' : '';
                /* translators: %s: date */
                $since = '<br><small>' . esc_html(sprintf(__('Since %s UTC', 'draco-insomnis'), gmdate('Y-m-d H:i', (int) ($s['since'] ?? time())))) . ((bool) ($s['chosen'] ?? false) ? ' · ' . esc_html__('your choice', 'draco-insomnis') : '') . '</small>';
                // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- bulkCell, bulkBox and bulkHeadCell escape; every other part is escaped here
                echo '<tr>' . self::bulkBox($form, 'plugins[]', (string) $slug, (string) $slug) . '<td><strong>' . esc_html((string) $slug) . '</strong> ' . esc_html((string) $s['version']) . '<br><small>' . esc_html((string) $s['title']) . '</small></td>'
                    . '<td>' . Brand::pill($modes[$mode] ?? $mode, $state) . $since . $note . '</td><td>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- pill and notes escape
                echo self::form('vpatch_mode'); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
                echo '<input type="hidden" name="plugin" value="' . esc_attr((string) $slug) . '"><select name="mode" aria-label="' . esc_attr__('Shield', 'draco-insomnis') . '">';
                echo '<option value="auto">' . esc_html__('Automatic', 'draco-insomnis') . '</option>';
                foreach ($modes as $value => $label) {
                    echo '<option value="' . esc_attr($value) . '"' . selected((bool) ($s['chosen'] ?? false) && $mode === $value, true, false) . '>' . esc_html($label) . '</option>';
                }
                echo '</select> ';
                submit_button(__('Apply', 'draco-insomnis'), 'secondary small', 'submit', false);
                echo '</form></td></tr>';
            }
            echo '</tbody>' . ($boxes ? '<tfoot><tr>' . self::bulkHeadCell($form) . '<td colspan="3"></td></tr></tfoot>' : '') . '</table></div>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- bulkHeadCell escapes
            self::bulkBarBottom($form, $choices);
        } elseif ($on) {
            echo '<p class="description">' . esc_html__('No plugin needs the shield now.', 'draco-insomnis') . '</p>';
        }
        echo '</div>';
    }

    private static function resetCard(): void
    {
        Brand::card('backup', __('Start again', 'draco-insomnis'), __('Deletes everything Vigía recorded, and the next scan takes a new baseline. The «Switched off by Vigía» list and its undo buttons go too: administrators without their rights, deactivated plugins and unscheduled tasks stay that way and must be restored by hand. Files in Quarantine stay. Only after cleaning the site, or if the baseline was taken on a site you did not trust.', 'draco-insomnis'));
        echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '">';
        wp_nonce_field(self::ACTION);
        echo '<input type="hidden" name="action" value="' . esc_attr(self::ACTION) . '"><input type="hidden" name="do" value="reset">';
        echo '<button type="submit" class="button"' . Brand::ask(__('Empty Vigía and take a new baseline on the next scan?', 'draco-insomnis')) . '>' . esc_html__('Empty Vigía', 'draco-insomnis') . '</button>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Brand::ask escapes
        echo '</form>';
        Brand::cardEnd();
    }

    private static function form(string $do): string
    {
        return '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '" style="display:inline">'
            . wp_nonce_field(self::ACTION, '_wpnonce', true, false)
            . '<input type="hidden" name="action" value="' . esc_attr(self::ACTION) . '"><input type="hidden" name="do" value="' . esc_attr($do) . '">';
    }

    /** @return array<string, string> */
    public static function kinds(): array
    {
        return [
            Diff::CORE => __('WordPress core file', 'draco-insomnis'),
            Diff::ADMIN => __('Administrator', 'draco-insomnis'),
            Diff::MU_PLUGIN => __('Must-use plugin', 'draco-insomnis'),
            Diff::DROPIN => __('Drop-in', 'draco-insomnis'),
            Diff::UPLOAD_PHP => __('PHP file in uploads', 'draco-insomnis'),
            Diff::CRON => __('Scheduled task without code', 'draco-insomnis'),
            Diff::CRITICAL => __('Configuration file', 'draco-insomnis'),
            Diff::PLUGIN => __('Active plugin', 'draco-insomnis'),
            Diff::VERSION => __('Installed WordPress or theme', 'draco-insomnis'),
            Diff::PLUGIN_FILE => __('Plugin file', 'draco-insomnis'),
            Diff::THEME_FILE => __('Theme file', 'draco-insomnis'),
            Diff::PAGE => __('Seen by a visitor', 'draco-insomnis'),
            Diff::DB => __('Database', 'draco-insomnis'),
            Diff::EXPOSURE => __('Seen from the web', 'draco-insomnis'),
        ];
    }

    public static function eventLabel(string $event, int $back): string
    {
        if ($event === Diff::BACK) {
            /* translators: %d: how many times it came back */
            return sprintf(__('Came back after being removed (%d×)', 'draco-insomnis'), $back);
        }
        $labels = [
            Diff::NEW => __('New', 'draco-insomnis'),
            Diff::CHANGED => __('Changed', 'draco-insomnis'),
            Diff::RESTORE => __('Back with a restored backup', 'draco-insomnis'),
            Remediation::BLOCK => __('Access blocked', 'draco-insomnis'),
            Remediation::UNBLOCK => __('Block lifted', 'draco-insomnis'),
            Remediation::QUARANTINE => __('Moved to quarantine', 'draco-insomnis'),
            Remediation::RESTORE => __('Restored from quarantine', 'draco-insomnis'),
            Remediation::REPLACE_CORE => __('Replaced with the official copy', 'draco-insomnis'),
            Remediation::DELETE => __('Deleted for good', 'draco-insomnis'),
            Remediation::REPLACE_PLUGIN => __('Replaced with the official copy', 'draco-insomnis'),
            Remediation::CLEAN_DB => __('Injected code removed', 'draco-insomnis'),
            Remediation::REVOKE_ADMIN => __('Administrator rights removed', 'draco-insomnis'),
            Remediation::RESTORE_ADMIN => __('Administrator rights given back', 'draco-insomnis'),
            Remediation::DEACTIVATE_PLUGIN => __('Plugin deactivated', 'draco-insomnis'),
            Remediation::ACTIVATE_PLUGIN => __('Plugin activated again', 'draco-insomnis'),
            Remediation::UNSCHEDULE => __('Task unscheduled', 'draco-insomnis'),
            Remediation::RESCHEDULE => __('Task scheduled again', 'draco-insomnis'),
            Remediation::FIX => __('Fixed', 'draco-insomnis'),
            Remediation::UNFIX => __('Fix undone', 'draco-insomnis'),
            Remediation::ACCEPT => __('Marked as expected', 'draco-insomnis'),
            Remediation::UNACCEPT => __('No longer expected', 'draco-insomnis'),
            Store::ORIGIN => __('Origin', 'draco-insomnis'),
            Store::MINE => __('It was me', 'draco-insomnis'),
        ];

        return $labels[$event] ?? $event;
    }

    public static function severityLabel(string $severity): string
    {
        $labels = [
            Diff::INFO => __('Note', 'draco-insomnis'),
            Diff::MEDIUM => __('Medium', 'draco-insomnis'),
            Diff::HIGH => __('High', 'draco-insomnis'),
            Diff::CRITICAL_LEVEL => __('Critical', 'draco-insomnis'),
        ];

        return $labels[$severity] ?? $severity;
    }

    private static function severityPill(string $severity): string
    {
        $tones = [Diff::MEDIUM => 'warn', Diff::HIGH => 'bad', Diff::CRITICAL_LEVEL => 'bad'];

        return Brand::pill(self::severityLabel($severity), $tones[$severity] ?? 'off');
    }

    /**
     * The two lines of the Overview card.
     *
     * @return array{0: string, 1: string}
     */
    public static function facts(): array
    {
        $last = Scanner::last();
        if ($last === null) {
            return [__('No scan yet.', 'draco-insomnis'), __('Takes a baseline of the site, then shows only what is new or comes back.', 'draco-insomnis')];
        }
        $serious = 0;
        foreach (Store::findings(50) as $f) {
            if (in_array($f['severity'], [Diff::HIGH, Diff::CRITICAL_LEVEL], true) && strtotime((string) $f['observed_at'] . ' UTC') > time() - 30 * DAY_IN_SECONDS) {
                $serious++;
            }
        }

        $adv = Advisories\Advisories::enabled() ? Advisories\Advisories::result() : null;
        if ($adv !== null) {
            foreach ((array) $adv['items'] as $f) {
                $serious += in_array($f['severity'], [Diff::HIGH, Diff::CRITICAL_LEVEL], true) ? 1 : 0;
            }
        }

        return [
            self::lastLine($last),
            /* translators: %d: number of findings */
            $serious > 0 ? sprintf(__('%d high or critical findings in the last 30 days.', 'draco-insomnis'), $serious) : __('Nothing high or critical in the last 30 days.', 'draco-insomnis'),
        ];
    }
}
