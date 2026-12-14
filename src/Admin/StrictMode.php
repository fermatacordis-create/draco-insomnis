<?php

declare(strict_types=1);

namespace DracoInsomnis\Admin;

use DracoInsomnis\Input;
use DracoInsomnis\Login\AccountLock;
use DracoInsomnis\Login\RecoveryFile;
use DracoInsomnis\Login\RecoveryFileCheck;
use DracoInsomnis\Mail\Template;
use DracoInsomnis\Shield\Guard;
use DracoInsomnis\Shield\Store;

defined('ABSPATH') || exit;

/**
 * Strict mode (docs/adr/0019): Draco's settings can be seen but not changed, and Draco cannot be switched
 * off from the dashboard, until someone uploads an unlock file to the server, next to wp-config.php. A
 * stolen session, a stolen password or even a stolen passkey is not enough: it takes the hosting.
 *
 * Off by default; the owner switches it on. Once on, only the file unlocks (for 15 minutes, for that person
 * in that session), and switching it off needs the file too. Emergency: define('DRACO_STRICT_OFF', true);
 * in wp-config.php, which also needs the server.
 *
 * What it guards: the saves of Draco's screens (the admin-post actions below), removing other people's
 * passkeys or login app, and deactivating or deleting Draco (or the plugin that bundles it). Each person's
 * own passkeys, login app and recovery e-mails stay theirs to manage. Draco's own automatic changes, cron,
 * WP-CLI and updates are not touched: the gate looks only at what a person does in the dashboard.
 */
final class StrictMode
{
    public const OPTION = 'draco_strict';
    public const SLUG = 'draco-insomnis-strict';
    public const ACTION = 'draco_strict';
    /** The pending unlock request: file id, hash of its code, when, tries. */
    public const META_REQUEST = '_draco_strict_request';
    /** The open window: until when, and the hash of the session it belongs to. */
    public const META_OPEN = '_draco_strict_open';
    public const WINDOW = 900;
    public const MAX_TRIES = 5;
    public const PER_USER_HOUR = 3;
    private const KEY = 'draco_strict_';

    /** The saves that change Draco's settings or whom it trusts. */
    public const GUARDED = [
        'draco_admin',            // anti-bot shield
        'draco_gate_admin',       // forms and sign-ups
        'draco_mfa_admin',        // two-step login, co-signature, account lock
        'draco_waf_admin',        // firewall
        'draco_anticopy_admin',   // anti-copy
        'draco_guardia_admin',    // Vigía: approvals, trusted themes, fixes
        'draco_mail_admin',       // site mail
        'draco_passkeys_reset',   // removing someone else's passkeys
        'draco_login_app_reset',  // switching off someone else's login app
    ];

    public static function active(): bool
    {
        return get_option(self::OPTION, 'no') === 'yes' && !(defined('DRACO_STRICT_OFF') && DRACO_STRICT_OFF);
    }

    public static function register(): void
    {
        add_action('admin_menu', [self::class, 'menu'], 50); // last in Draco's menu
        if (!self::active()) {
            return;
        }
        add_action('admin_init', [self::class, 'gate'], 0);
        add_filter('pre_update_option_active_plugins', [self::class, 'keepActive'], 10, 2);
        add_filter('pre_update_site_option_active_sitewide_plugins', [self::class, 'keepActiveNetwork'], 10, 2);
        add_filter('plugin_action_links', [self::class, 'links'], 99, 2);
        add_filter('network_admin_plugin_action_links', [self::class, 'links'], 99, 2);
        add_action('delete_plugin', [self::class, 'noDelete']);
    }

    public static function menu(): void
    {
        if (Brand::nestedParent() !== '') {
            return; // Brand::menuNested() registers it inside the host plugin's menu.
        }
        $title = __('Strict mode', 'draco-insomnis');
        add_submenu_page(Brand::PARENT, $title, $title, 'manage_options', self::SLUG, [self::class, 'render']);
    }

    /** 'on' or 'off', for the tab. */
    public static function state(): string
    {
        return self::active() ? 'on' : 'off';
    }

    /** A person in the dashboard, not WP-CLI, cron or Draco's own work on a visit. */
    public static function human(): bool
    {
        return is_user_logged_in() && !(defined('WP_CLI') && WP_CLI) && !wp_doing_cron();
    }

    private static function sessionHash(): string
    {
        $token = function_exists('wp_get_session_token') ? (string) wp_get_session_token() : '';

        return hash_hmac('sha256', 'strict|' . $token, wp_salt('auth'));
    }

    /** Unlocked for the current person, in this session, now. */
    public static function open(): bool
    {
        $userId = get_current_user_id();
        if ($userId === 0) {
            return false;
        }
        $o = get_user_meta($userId, self::META_OPEN, true);

        return is_array($o) && (int) ($o['until'] ?? 0) > time() && hash_equals((string) ($o['session'] ?? ''), self::sessionHash());
    }

    public static function until(): int
    {
        $o = get_user_meta(get_current_user_id(), self::META_OPEN, true);

        return is_array($o) ? (int) ($o['until'] ?? 0) : 0;
    }

    /** Whether a dashboard request is one strict mode refuses while locked. */
    public static function guarded(string $page, string $action): bool
    {
        if ($page === 'admin-post.php') {
            return in_array($action, self::GUARDED, true);
        }

        return $page === 'plugins.php' && in_array($action, ['deactivate', 'deactivate-selected', 'delete-selected'], true);
    }

    /** admin_init: a guarded save while locked goes back with a notice and changes nothing. */
    public static function gate(): void
    {
        if (!self::human() || self::open()) {
            return;
        }
        global $pagenow;
        $action = Input::post('action') !== '' ? Input::post('action') : Input::get('action');
        if ($action === '-1' || $action === '') {
            $action = Input::post('action2') !== '' ? Input::post('action2') : $action;
        }
        if (!self::guarded((string) $pagenow, $action)) {
            return;
        }
        if ($pagenow === 'plugins.php' && !self::touchesDraco()) {
            return;
        }
        self::log('strict:refused', ['action' => $action, 'page' => (string) $pagenow]);
        $back = wp_get_referer();
        wp_safe_redirect(add_query_arg('draco_strict', 'locked', $back !== false ? $back : admin_url('admin.php?page=' . self::SLUG)));
        exit;
    }

    /** The plugin entries that keep Draco running: Draco's own, or the plugin that bundles it. @return list<string> */
    public static function protectedPlugins(): array
    {
        $own = plugin_basename(DRACO_INSOMNIS_FILE);
        if (!\DracoInsomnis\Plugin::bundled()) {
            return [$own];
        }
        $top = strtok($own, '/');
        $list = [];
        foreach (array_merge((array) get_option('active_plugins', []), array_keys((array) get_site_option('active_sitewide_plugins', []))) as $p) {
            if (is_string($p) && $top !== false && str_starts_with($p, $top . '/')) {
                $list[] = $p;
            }
        }

        return array_values(array_unique($list));
    }

    private static function touchesDraco(): bool
    {
        $asked = [];
        foreach (['plugin', 'checked'] as $field) {
            $v = isset($_REQUEST[$field]) ? wp_unslash($_REQUEST[$field]) : []; // phpcs:ignore WordPress.Security.NonceVerification.Recommended,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- only compared with plugin names; WordPress checks the nonce after
            foreach ((array) $v as $p) {
                $asked[] = sanitize_text_field((string) $p);
            }
        }

        return array_intersect($asked, self::protectedPlugins()) !== [];
    }

    /**
     * Any other way of switching Draco off by a person (the REST API, another plugin's screen): it stays on.
     *
     * @param mixed $new
     * @param mixed $old
     * @return mixed
     */
    public static function keepActive($new, $old)
    {
        if (!is_array($new) || !is_array($old) || !self::human() || self::open()) {
            return $new;
        }
        $kept = [];
        foreach (self::protectedPlugins() as $p) {
            if (in_array($p, $old, true) && !in_array($p, $new, true)) {
                $new[] = $p;
                $kept[] = $p;
            }
        }
        if ($kept !== []) {
            self::log('strict:kept_active', ['plugins' => implode(',', $kept)]);
        }

        return $new;
    }

    /**
     * @param mixed $new
     * @param mixed $old
     * @return mixed
     */
    public static function keepActiveNetwork($new, $old)
    {
        if (!is_array($new) || !is_array($old) || !self::human() || self::open()) {
            return $new;
        }
        foreach (self::protectedPlugins() as $p) {
            if (isset($old[$p]) && !isset($new[$p])) {
                $new[$p] = $old[$p];
                self::log('strict:kept_active', ['plugins' => $p]);
            }
        }

        return $new;
    }

    /**
     * «Deactivate» and «Delete» of Draco become a note while locked.
     *
     * @param array<int|string, string> $links
     * @return array<int|string, string>
     */
    public static function links(array $links, string $file): array
    {
        if (!in_array($file, self::protectedPlugins(), true) || self::open()) {
            return $links;
        }
        unset($links['deactivate'], $links['delete']);
        $links['draco_strict'] = '<a href="' . esc_url(admin_url('admin.php?page=' . self::SLUG)) . '">' . esc_html__('Locked by strict mode', 'draco-insomnis') . '</a>';

        return $links;
    }

    public static function noDelete(string $file): void
    {
        if (self::human() && !self::open() && in_array($file, self::protectedPlugins(), true)) {
            self::log('strict:refused', ['action' => 'delete_plugin', 'plugin' => $file]);
            wp_die(esc_html__('Strict mode is on: Draco cannot be deleted until it is unlocked with a file on the server.', 'draco-insomnis'), '', ['response' => 403, 'back_link' => true]);
        }
    }

    /** At the top of Draco's screens: locked or open, and the result of a refused save. */
    public static function banner(string $page): void
    {
        if (!self::active() || $page === self::SLUG) {
            return;
        }
        $url = admin_url('admin.php?page=' . self::SLUG);
        if (self::open()) {
            /* translators: %s: time */
            Brand::notice('warning', sprintf(__('Strict mode is unlocked until %s: settings can be changed.', 'draco-insomnis'), wp_date((string) get_option('time_format', 'H:i'), self::until())), $url, __('Lock now', 'draco-insomnis'));

            return;
        }
        $text = Input::get('draco_strict') === 'locked'
            ? __('Nothing was changed: strict mode is on. Unlock it with a file on the server first.', 'draco-insomnis')
            : __('Strict mode is on: these settings can be seen but not changed.', 'draco-insomnis');
        Brand::notice(Input::get('draco_strict') === 'locked' ? 'error' : 'info', $text, $url, __('Unlock with a file', 'draco-insomnis'));
    }

    /** May this person unlock, switch on or switch off: an administrator the account lock approves. */
    public static function allowedUser(\WP_User $user): bool
    {
        return user_can($user, 'manage_options') && RecoveryFile::eligible($user);
    }

    public static function render(): void
    {
        $user = wp_get_current_user();
        $code = '';
        $result = '';
        if (Input::method() === 'POST') {
            check_admin_referer(self::ACTION);
            [$result, $code] = self::act(Input::post('do'), $user);
        }
        Brand::open(__('Strict mode', 'draco-insomnis'), __('Lock Draco so that only someone who can upload files to the server can change its settings or switch it off.', 'draco-insomnis'));
        if ($result !== '' && ($m = self::message($result)) !== null) {
            Brand::notice($m[0], $m[1]);
        }
        if (defined('DRACO_STRICT_OFF') && DRACO_STRICT_OFF) {
            Brand::notice('warning', __('DRACO_STRICT_OFF is set in wp-config.php: strict mode is off. Remove that line when you are done.', 'draco-insomnis'));
        }
        self::explain();
        if (!self::allowedUser($user)) {
            Brand::notice('info', __('Only an approved administrator can manage strict mode.', 'draco-insomnis'));
            Brand::close();

            return;
        }
        Brand::card('lock', __('Strict mode', 'draco-insomnis'), '', Brand::pill(Brand::stateLabel(self::active() ? 'on' : 'off'), self::active() ? 'on' : 'off'));
        if (!self::active()) {
            echo '<p>' . esc_html__('Switch it on when the site is set up the way you want. Before you do, make sure you can upload files to the server: without that, nobody can change Draco\'s settings.', 'draco-insomnis') . '</p>';
            self::button('on', __('Switch on strict mode', 'draco-insomnis'), 'primary');
        } elseif (self::open()) {
            /* translators: %s: time */
            echo '<p>' . esc_html(sprintf(__('Unlocked for you until %s. Draco\'s settings can be changed and Draco can be switched off.', 'draco-insomnis'), wp_date((string) get_option('time_format', 'H:i'), self::until()))) . '</p>';
            self::button('lock', __('Lock now', 'draco-insomnis'), 'primary');
            echo ' ';
            self::button('off', __('Switch off strict mode', 'draco-insomnis'), 'secondary');
        } else {
            $req = self::request((int) $user->ID);
            if ($req === null) {
                echo '<p>' . esc_html__('To change a setting, ask for an unlock file, upload it next to wp-config.php and press «I have uploaded it». The settings stay open for 15 minutes, for you only.', 'draco-insomnis') . '</p>';
                self::button('ask', __('Unlock with a file', 'draco-insomnis'), 'primary');
            } else {
                self::steps($req, $code);
            }
        }
        Brand::cardEnd();
        Brand::close();
    }

    /** «What strict mode does»: the same card in every state, above the switch. */
    private static function explain(): void
    {
        $off = '<code>' . esc_html("define('DRACO_STRICT_OFF', true);") . '</code>';
        $sections = [
            [__('What it protects you from', 'draco-insomnis'), [
                ['shield', esc_html__('Someone may get into the dashboard as an administrator: with a stolen password, session or passkey, through a hijacked browser, or with an account a vulnerable plugin created. Without strict mode, they could switch Draco off or weaken it before doing harm. With it, they also need access to the server.', 'draco-insomnis')],
            ]],
            [__('While it is on', 'draco-insomnis'), [
                ['visibility', esc_html__('Draco\'s settings can be seen but not changed.', 'draco-insomnis')],
                ['admin-plugins', esc_html__('Draco cannot be deactivated or deleted from the dashboard. Neither can the plugin Draco comes in, if it came inside another plugin.', 'draco-insomnis')],
                ['admin-users', esc_html__('Nobody can remove other people\'s passkeys or switch off their login app. Your own passkeys, login app and recovery e-mails stay yours to manage.', 'draco-insomnis')],
                ['lock', esc_html__('Switching strict mode off also takes an unlock file.', 'draco-insomnis')],
            ]],
            [__('What keeps working as usual', 'draco-insomnis'), [
                ['yes-alt', esc_html__('All of Draco\'s protection and its automatic work: the firewall, Vigía scans, alerts and blocks. Draco\'s updates too.', 'draco-insomnis')],
                ['admin-site-alt3', esc_html__('Logging in, the rest of the site, other plugins and content. Strict mode locks only Draco.', 'draco-insomnis')],
            ]],
            [__('To change something', 'draco-insomnis'), [
                ['upload', esc_html__('An approved administrator asks for an unlock file on this screen. Within 15 minutes, they upload it with FTP or the hosting file manager to the folder that holds wp-config.php.', 'draco-insomnis')],
                ['clock', esc_html__('The settings then stay open for 15 minutes, only for that person and in that session. «Lock now» closes them sooner.', 'draco-insomnis')],
                ['trash', esc_html__('The file works only once. Draco deletes it; if the host does not let it, Draco asks you to delete it.', 'draco-insomnis')],
                ['email-alt', esc_html__('Every switch on, switch off and unlock is e-mailed to the approved administrators and the site owner\'s address, and logged.', 'draco-insomnis')],
            ]],
            [__('Before switching it on', 'draco-insomnis'), [
                ['warning', esc_html__('Make sure you can upload files to the server, with FTP or the hosting file manager. Without that, nobody can change Draco\'s settings.', 'draco-insomnis')],
            ]],
            [__('In an emergency', 'draco-insomnis'), [
                /* translators: %s: a line of PHP code */
                ['sos', sprintf(esc_html__('Add %s to wp-config.php to switch strict mode off. This also needs access to the server. Remove the line when you are done.', 'draco-insomnis'), $off)],
            ]],
            [__('When to use it', 'draco-insomnis'), [
                ['lightbulb', esc_html__('Once the site is set up the way you want. Above all when several people or clients have administrator accounts.', 'draco-insomnis')],
            ]],
        ];
        Brand::card('info-outline', __('What strict mode does', 'draco-insomnis'), '', '', 'info');
        foreach ($sections as [$heading, $items]) {
            echo '<h3 style="margin:14px 0 2px">' . esc_html($heading) . '</h3><ul class="draco-list">';
            foreach ($items as [$icon, $html]) {
                echo '<li><span class="dashicons dashicons-' . esc_attr($icon) . '" aria-hidden="true"></span>' . wp_kses($html, ['code' => []]) . '</li>';
            }
            echo '</ul>';
        }
        Brand::cardEnd();
    }

    /** @param array{fid: string, at: int} $req */
    private static function steps(array $req, string $code): void
    {
        $name = RecoveryFileCheck::fileName($req['fid'], 'unlock');
        $until = wp_date((string) get_option('time_format', 'H:i'), (int) $req['at'] + RecoveryFileCheck::TTL);
        echo '<ol>';
        if ($code !== '') {
            $content = RecoveryFileCheck::content($code, 'unlock');
            echo '<li>' . esc_html__('Download this file, without changing its name or its content:', 'draco-insomnis')
                . '<br><a class="button" style="margin:8px 0" download="' . esc_attr($name) . '" href="data:text/plain;base64,' . esc_attr(base64_encode($content)) . '">' . esc_html($name) . '</a>'
                . '<br><small>' . esc_html__('Or create it yourself with exactly this line:', 'draco-insomnis') . '</small>'
                . '<textarea readonly rows="3" style="width:100%;font:12px monospace" onclick="this.select()">' . esc_textarea($content) . '</textarea>'
                . '<small>' . esc_html__('This line is shown only once. If you leave this page, ask for a new file.', 'draco-insomnis') . '</small></li>';
        } else {
            /* translators: %s: file name */
            echo '<li>' . esc_html(sprintf(__('Upload the file %s you downloaded.', 'draco-insomnis'), $name)) . '</li>';
        }
        echo '<li>' . esc_html__('Upload it with FTP or the hosting file manager to the folder that holds wp-config.php. Not to wp-content or uploads.', 'draco-insomnis') . '</li>';
        /* translators: %s: time */
        echo '<li>' . esc_html(sprintf(__('Do it before %s, then press the button.', 'draco-insomnis'), $until)) . '</li></ol>';
        self::button('check', __('I have uploaded it', 'draco-insomnis'), 'primary');
        echo ' ';
        self::button('cancel', __('Start again', 'draco-insomnis'), 'secondary');
    }

    private static function button(string $do, string $label, string $kind): void
    {
        echo '<form method="post" action="' . esc_url(admin_url('admin.php?page=' . self::SLUG)) . '" style="display:inline-block;margin:4px 0">';
        wp_nonce_field(self::ACTION);
        echo '<input type="hidden" name="do" value="' . esc_attr($do) . '">';
        submit_button($label, $kind, 'submit', false);
        echo '</form>';
    }

    /**
     * One step. Returns [result, code]; the code is only there right after 'ask', to show the file once.
     *
     * @return array{0: string, 1: string}
     */
    public static function act(string $do, \WP_User $user): array
    {
        if (!self::allowedUser($user)) {
            return ['denied', ''];
        }
        $userId = (int) $user->ID;
        switch ($do) {
            case 'on':
                if (self::active()) {
                    return ['', ''];
                }
                update_option(self::OPTION, 'yes', true);
                self::log('strict:on', []);
                self::tell($user, 'on');

                return ['on', ''];
            case 'off':
                if (!self::open()) {
                    return ['locked', ''];
                }
                update_option(self::OPTION, 'no', true);
                delete_user_meta($userId, self::META_OPEN);
                self::log('strict:off', []);
                self::tell($user, 'off');

                return ['off', ''];
            case 'lock':
                delete_user_meta($userId, self::META_OPEN);

                return ['locked_again', ''];
            case 'cancel':
                self::forget($userId);

                return ['', ''];
            case 'ask':
                if (!self::active()) {
                    return ['', ''];
                }
                if (Store::bump(self::KEY . 'u_' . $userId, HOUR_IN_SECONDS) > self::PER_USER_HOUR) {
                    return ['busy', ''];
                }
                $code = RecoveryFileCheck::newCode();
                update_user_meta($userId, self::META_REQUEST, ['fid' => RecoveryFileCheck::newId(), 'hash' => self::hash($code), 'at' => time(), 'tries' => 0]);
                self::log('strict:asked', []);

                return ['', $code];
            case 'check':
                return [self::check($user), ''];
        }

        return ['', ''];
    }

    /** @return array{fid: string, hash: string, at: int, tries: int}|null */
    public static function request(int $userId): ?array
    {
        $r = get_user_meta($userId, self::META_REQUEST, true);
        if (!is_array($r) || !isset($r['fid'], $r['hash'], $r['at'])) {
            return null;
        }
        if (time() > (int) $r['at'] + RecoveryFileCheck::TTL) {
            delete_user_meta($userId, self::META_REQUEST);

            return null;
        }

        return ['fid' => (string) $r['fid'], 'hash' => (string) $r['hash'], 'at' => (int) $r['at'], 'tries' => (int) ($r['tries'] ?? 0)];
    }

    /** 'open', 'missing', 'not_plain', 'too_big', 'old', 'late', 'bad_content', 'wrong', 'expired' or 'tries'. */
    private static function check(\WP_User $user): string
    {
        $userId = (int) $user->ID;
        $req = self::request($userId);
        if ($req === null) {
            return 'expired';
        }
        [$result, $code] = RecoveryFileCheck::read(RecoveryFile::folder(), $req['fid'], $req['at'], time(), 'unlock');
        if ($result === 'ok' && !hash_equals($req['hash'], self::hash($code))) {
            $result = 'wrong';
        }
        if ($result !== 'ok') {
            $req['tries']++;
            if ($req['tries'] >= self::MAX_TRIES) {
                self::forget($userId);

                return 'tries';
            }
            update_user_meta($userId, self::META_REQUEST, $req);

            return $result;
        }
        $removed = RecoveryFileCheck::remove(RecoveryFile::folder(), $req['fid'], 'unlock');
        delete_user_meta($userId, self::META_REQUEST);
        update_user_meta($userId, self::META_OPEN, ['until' => time() + self::WINDOW, 'session' => self::sessionHash()]);
        self::log('strict:unlocked', ['file_removed' => $removed]);
        self::tell($user, 'unlocked');

        return $removed ? 'open' : 'open_left';
    }

    private static function forget(int $userId): void
    {
        $req = self::request($userId);
        if ($req !== null) {
            RecoveryFileCheck::remove(RecoveryFile::folder(), $req['fid'], 'unlock');
        }
        delete_user_meta($userId, self::META_REQUEST);
    }

    private static function hash(string $code): string
    {
        return hash_hmac('sha256', 'strict-unlock|' . $code, wp_salt('auth'));
    }

    /** @return array{0: string, 1: string}|null */
    private static function message(string $result): ?array
    {
        $m = [
            'on' => ['success', __('Strict mode is on. From now on, changing Draco\'s settings takes a file on the server.', 'draco-insomnis')],
            'off' => ['success', __('Strict mode is off.', 'draco-insomnis')],
            'open' => ['success', __('Unlocked for 15 minutes. The file was deleted from the server.', 'draco-insomnis')],
            'open_left' => ['warning', __('Unlocked for 15 minutes, but this host did not let Draco delete the file: delete it from the server now. It cannot be used again.', 'draco-insomnis')],
            'locked_again' => ['success', __('Locked again.', 'draco-insomnis')],
            'locked' => ['error', __('Unlock it with a file first.', 'draco-insomnis')],
            'busy' => ['error', __('Too many requests. Try again in an hour.', 'draco-insomnis')],
            'denied' => ['error', __('Only an approved administrator can manage strict mode.', 'draco-insomnis')],
            'missing' => ['error', __('The file is not there yet. Check its name and that it is in the folder of wp-config.php.', 'draco-insomnis')],
            'not_plain' => ['error', __('That is not a plain file. Upload the file itself, not a link.', 'draco-insomnis')],
            'too_big' => ['error', __('That file is not the one Draco gave you.', 'draco-insomnis')],
            'bad_content' => ['error', __('That file is not the one Draco gave you. Upload it again without changing it.', 'draco-insomnis')],
            'wrong' => ['error', __('That file is not the one Draco gave you. Upload it again without changing it.', 'draco-insomnis')],
            'old' => ['error', __('That file was there before you asked. Upload the new one.', 'draco-insomnis')],
            'late' => ['error', __('The time is over. Start again.', 'draco-insomnis')],
            'expired' => ['error', __('The time is over. Start again.', 'draco-insomnis')],
            'tries' => ['error', __('Too many tries. Start again.', 'draco-insomnis')],
        ];

        return $m[$result] ?? null;
    }

    /** Every approved administrator and the owner are told when strict mode is switched on, off or unlocked. */
    private static function tell(\WP_User $user, string $what): void
    {
        $site = wp_specialchars_decode((string) get_bloginfo('name'), ENT_QUOTES);
        $name = wp_specialchars_decode($user->display_name !== '' ? $user->display_name : $user->user_login, ENT_QUOTES);
        $when = wp_date('Y-m-d H:i');
        $ip = Guard::clientIp();
        if ($what === 'on') {
            /* translators: %s: site name */
            $subject = sprintf(__('[%s] Strict mode was switched on', 'draco-insomnis'), $site);
            /* translators: 1: person's name, 2: date and time, 3: IP address */
            $line = sprintf(__('%1$s switched on Draco\'s strict mode at %2$s, from %3$s. Changing Draco\'s settings now takes a file on the server.', 'draco-insomnis'), $name, $when, $ip);
        } elseif ($what === 'off') {
            /* translators: %s: site name */
            $subject = sprintf(__('[%s] Strict mode was switched off', 'draco-insomnis'), $site);
            /* translators: 1: person's name, 2: date and time, 3: IP address */
            $line = sprintf(__('%1$s switched off Draco\'s strict mode at %2$s, from %3$s, after unlocking it with a file on the server.', 'draco-insomnis'), $name, $when, $ip);
        } else {
            /* translators: %s: site name */
            $subject = sprintf(__('[%s] Draco\'s settings were unlocked with a file', 'draco-insomnis'), $site);
            /* translators: 1: person's name, 2: date and time, 3: IP address */
            $line = sprintf(__('%1$s unlocked Draco\'s settings for 15 minutes by uploading a file to the server, at %2$s, from %3$s.', 'draco-insomnis'), $name, $when, $ip);
        }
        $after = __('If nobody you know did this, someone can write files on your server: change the hosting and FTP passwords, and look at Vigía.', 'draco-insomnis');
        $to = [(string) $user->user_email];
        foreach (get_users(['role' => 'administrator', 'fields' => 'all']) as $admin) {
            if ($admin instanceof \WP_User && (!AccountLock::active() || AccountLock::approved($admin))) {
                $to[] = (string) $admin->user_email;
            }
        }
        $owner = AccountLock::ownerEmail();
        if ($owner !== '') {
            $to[] = $owner;
        }
        foreach (array_unique(array_filter(array_map('strtolower', $to), 'is_email')) as $email) {
            Template::send($email, $subject, $what === 'on' ? $line : "$line\n\n$after", __('Strict mode', 'draco-insomnis'), [$line], $what === 'on' ? [] : ['after' => [$after]]);
        }
    }

    /** @param array<string, mixed> $fields */
    private static function log(string $endpoint, array $fields): void
    {
        $ip = Guard::clientIp();
        Store::ensureTables();
        $user = wp_get_current_user();
        $fields['username'] = $user->ID > 0 ? $user->user_login : '';
        $fields['timestamp'] = time();
        Store::log($ip, $ip, $endpoint, ['score' => 0, 'verdict' => 'human', 'reasons' => ['strict_mode']], substr(Input::server('HTTP_USER_AGENT'), 0, 255), $fields);
    }
}
