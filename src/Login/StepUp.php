<?php

declare(strict_types=1);

namespace DracoInsomnis\Login;

use DracoInsomnis\Admin\Brand;
use DracoInsomnis\Input;
use DracoInsomnis\Shield\Guard;
use DracoInsomnis\Shield\Store;

defined('ABSPATH') || exit;

/**
 * A passkey before changing the site's code (docs/adr/0017, phase 1).
 *
 * Logging in is well guarded; what a session can do afterwards was not. Before a person installs, uploads,
 * updates, activates, edits or deletes a plugin or theme, or gives someone administrator, editor or shop-manager
 * rights, Draco asks them to confirm it is them: with a passkey (a stolen cookie cannot produce one), the
 * login app, or, for someone with neither, a code by e-mail (the owner's choice; a setting turns it into
 * "not allowed"). Then the same person, in the same session, is not asked again for a few minutes, like
 * sudo.
 *
 * Only what a person does in the dashboard is asked: WordPress's automatic updates, cron, WP-CLI, and what
 * other plugins do by themselves on the server (SOLΞ, Kuxu) go on as before. A second administrator's
 * confirmation (maker-checker) is phase 2.
 */
final class StepUp
{
    public const OPTION = 'draco_stepup';
    public const OPTION_MINUTES = 'draco_stepup_minutes';
    public const OPTION_NOPASSKEY = 'draco_stepup_nopasskey';
    public const SLUG = 'draco-confirm';
    public const META_OPEN = '_draco_stepup_open';
    public const META_CODE = '_draco_stepup_code';
    public const CODE_TTL = 900;
    public const MAX_TRIES = 5;
    private const NONCE = 'draco_stepup';
    /** @var array{user: int, how: string, id: string}|null */
    private static ?array $passed = null;

    /** update.php and update-core.php actions that put new code on the site. */
    private const UPDATE_ACTIONS = ['install-plugin', 'upload-plugin', 'install-theme', 'upload-theme', 'upgrade-plugin', 'upgrade-theme', 'update-selected', 'update-selected-themes', 'do-core-upgrade', 'do-core-reinstall', 'do-plugin-upgrade', 'do-theme-upgrade'];
    /** admin-ajax actions of the same kind (the "shiny" installs, updates and deletions, and the code editors' save). */
    private const AJAX_ACTIONS = ['install-plugin', 'update-plugin', 'delete-plugin', 'install-theme', 'update-theme', 'delete-theme', 'edit-theme-plugin-file'];
    /** Capabilities that make a role "privileged": giving it to someone is asked for. */
    private const PRIVILEGED_CAPS = ['manage_options', 'edit_others_posts', 'manage_woocommerce', 'promote_users', 'edit_users', 'install_plugins', 'edit_plugins'];

    public static function active(): bool
    {
        return get_option(self::OPTION, 'yes') === 'yes' && Mfa::active() && !(defined('DRACO_STEPUP_OFF') && DRACO_STEPUP_OFF);
    }

    public static function minutes(): int
    {
        $m = (int) get_option(self::OPTION_MINUTES, '10');

        return $m >= 5 && $m <= 15 ? $m : 10;
    }

    /** 'email' (a code by e-mail for those without a passkey or the app) or 'deny'. */
    public static function withoutPasskey(): string
    {
        return get_option(self::OPTION_NOPASSKEY, 'email') === 'deny' ? 'deny' : 'email';
    }

    public static function register(): void
    {
        if (!self::active()) {
            return;
        }
        add_action('admin_menu', [self::class, 'menu']);
        add_action('admin_init', [self::class, 'gate'], 1);
        add_filter('rest_pre_dispatch', [self::class, 'rest'], 10, 3);
    }

    public static function menu(): void
    {
        $title = __('Confirm it is you', 'draco-insomnis');
        $hook = add_submenu_page('', $title, $title, 'read', self::SLUG, [self::class, 'render']);
        if (is_string($hook) && $hook !== '') {
            add_action('load-' . $hook, [self::class, 'handle']);
        }
    }

    /** A person in the dashboard, not WP-CLI, cron or a plugin working by itself. */
    public static function human(): bool
    {
        return is_user_logged_in() && !(defined('WP_CLI') && WP_CLI) && !wp_doing_cron();
    }

    private static function sessionHash(): string
    {
        $token = function_exists('wp_get_session_token') ? (string) wp_get_session_token() : '';

        return hash_hmac('sha256', 'stepup|' . $token, wp_salt('auth'));
    }

    /** Confirmed a moment ago by this person, in this session. */
    public static function open(): bool
    {
        $userId = get_current_user_id();
        if ($userId === 0) {
            return false;
        }
        $o = get_user_meta($userId, self::META_OPEN, true);

        return is_array($o) && (int) ($o['until'] ?? 0) > time() && hash_equals((string) ($o['session'] ?? ''), self::sessionHash());
    }

    /**
     * The confirmation behind what this request is doing, for the record of changes (docs/adr/0024): how
     * the person confirmed and its id, the same for everything done in one window. Null when nobody did:
     * no window, the confirmation switched off, cron, WP-CLI or an application password.
     *
     * @return array{how: string, id: string}|null
     */
    public static function confirmation(): ?array
    {
        if (!self::active() || !self::human() || did_action('application_password_did_authenticate') > 0) {
            return null;
        }
        $userId = get_current_user_id();
        // Let through at the start of this request: a long update may end after the window does.
        if (self::$passed !== null && self::$passed['user'] === $userId) {
            return ['how' => self::$passed['how'], 'id' => self::$passed['id']];
        }
        if (!self::open()) {
            return null;
        }
        $o = (array) get_user_meta($userId, self::META_OPEN, true);

        return ['how' => (string) ($o['how'] ?? 'unknown'), 'id' => (string) ($o['id'] ?? '')];
    }

    /** Keeps the confirmation that let this request through. */
    private static function passed(): void
    {
        $c = self::confirmation();
        self::$passed = $c === null ? null : ['user' => get_current_user_id()] + $c;
    }

    public static function openNow(int $userId, string $how): void
    {
        update_user_meta($userId, self::META_OPEN, ['until' => time() + self::minutes() * MINUTE_IN_SECONDS, 'session' => self::sessionHash(), 'how' => $how, 'id' => bin2hex(random_bytes(8))]);
        delete_user_meta($userId, self::META_CODE);
        self::log('stepup:confirmed', ['how' => $how]);
    }

    /** A role that can change the site, its users or its shop. */
    public static function privilegedRole(string $role): bool
    {
        $r = $role !== '' ? get_role($role) : null;
        if ($r === null) {
            return false;
        }
        foreach (self::PRIVILEGED_CAPS as $cap) {
            if (!empty($r->capabilities[$cap])) {
                return true;
            }
        }

        return false;
    }

    /**
     * What this dashboard request would do, if it is one to confirm: 'code' or 'role'; '' otherwise.
     *
     * @param array<string, mixed> $req the request's fields ($_REQUEST)
     */
    public static function classify(string $page, string $method, array $req): string
    {
        $action = (string) ($req['action'] ?? '');
        if (in_array($action, ['', '-1'], true)) {
            $action = (string) ($req['action2'] ?? '');
        }
        switch ($page) {
            case 'admin-ajax.php':
                return in_array($action, self::AJAX_ACTIONS, true) ? 'code' : '';
            case 'update.php':
            case 'update-core.php':
                return in_array($action, self::UPDATE_ACTIONS, true) ? 'code' : '';
            case 'plugin-install.php':
            case 'theme-install.php':
            case 'plugin-editor.php':
            case 'theme-editor.php':
                return 'code';
            case 'plugins.php':
                // delete-selected: the row's «Delete» link, the bulk action, and the «Yes, delete these files» step.
                return in_array($action, ['activate', 'activate-selected', 'delete-selected'], true) ? 'code' : '';
            case 'themes.php':
                // delete: a theme's «Delete» link; delete-selected: the network's themes list (multisite).
                return in_array($action, ['activate', 'delete', 'delete-selected'], true) ? 'code' : '';
            case 'user-new.php':
                return $method === 'POST' && self::privilegedRole((string) ($req['role'] ?? '')) ? 'role' : '';
            case 'users.php':
                // «Change role to…» sends changeit (or changeit2 under the list) with new_role / new_role2.
                $promote = $action === 'promote' || isset($req['changeit']) || isset($req['changeit2']);
                $role = (string) (isset($req['changeit2']) ? ($req['new_role2'] ?? '') : ($req['new_role'] ?? ($req['new_role2'] ?? '')));

                return $promote && self::privilegedRole($role) ? 'role' : '';
            case 'user-edit.php':
                if ($method !== 'POST' || !isset($req['role'])) {
                    return '';
                }
                $user = get_userdata((int) ($req['user_id'] ?? 0));
                $now = $user instanceof \WP_User ? (array) $user->roles : [];

                return self::privilegedRole((string) $req['role']) && !in_array((string) $req['role'], $now, true) ? 'role' : '';
        }

        return '';
    }

    /** @return array<string, mixed> */
    private static function request(): array
    {
        $out = [];
        foreach (['action', 'action2', 'role', 'new_role', 'new_role2', 'user_id', 'changeit', 'changeit2'] as $k) {
            if (isset($_REQUEST[$k]) && is_scalar($_REQUEST[$k])) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read to decide whether to ask; WordPress checks the nonce of the action itself
                $out[$k] = sanitize_text_field(wp_unslash((string) $_REQUEST[$k])); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
            }
        }

        return $out;
    }

    public static function confirmUrl(string $back = ''): string
    {
        return add_query_arg(array_filter(['page' => self::SLUG, 'back' => $back !== '' ? rawurlencode($back) : '']), admin_url('admin.php'));
    }

    /** admin_init: a request that changes code, without a recent confirmation, goes to confirm first. */
    public static function gate(): void
    {
        self::$passed = null;
        if (!self::human()) {
            return;
        }
        if (self::open()) {
            self::passed();

            return;
        }
        global $pagenow;
        $what = self::classify((string) $pagenow, Input::method(), self::request());
        if ($what === '') {
            return;
        }
        self::log('stepup:asked', ['what' => $what, 'page' => (string) $pagenow, 'action' => (string) (self::request()['action'] ?? '')]);
        if (wp_doing_ajax()) {
            $msg = __('Confirm it is you first (Draco Insomnis), then try again.', 'draco-insomnis');
            wp_send_json_error(['errorCode' => 'draco_confirm', 'errorMessage' => $msg, 'message' => $msg, 'confirm' => self::confirmUrl()]);
        }
        // A link (GET) comes back to itself once confirmed; a form (POST) goes back to its page, to send again.
        // The raw referer: wp_get_referer() gives nothing when it is the page being posted to (user-new.php).
        $back = Input::method() === 'GET' ? self::currentUrl() : self::absolute((string) wp_get_raw_referer());
        wp_safe_redirect(self::confirmUrl($back !== '' ? $back : admin_url()));
        exit;
    }

    private static function currentUrl(): string
    {
        // Raw, not Input::server(): sanitize_text_field() would strip the %2F of plugin=folder%2Ffile.php.
        $uri = isset($_SERVER['REQUEST_URI']) && is_string($_SERVER['REQUEST_URI']) ? esc_url_raw(wp_unslash($_SERVER['REQUEST_URI'])) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- esc_url_raw; back() checks it stays in the dashboard
        return self::absolute($uri);
    }

    /** A path of this site ("/wp-admin/…", as forms post in _wp_http_referer) as a full address; full addresses pass as they are. */
    private static function absolute(string $url): string
    {
        if ($url === '') {
            return admin_url();
        }
        if (!str_starts_with($url, '/') || str_starts_with($url, '//')) {
            return $url;
        }
        $base = wp_parse_url(admin_url());

        return ($base['scheme'] ?? 'http') . '://' . ($base['host'] ?? '') . (isset($base['port']) ? ':' . $base['port'] : '') . $url;
    }

    /**
     * The REST API's plugin and theme routes, used with a dashboard session (not an application password).
     *
     * @param mixed $result
     * @param mixed $server
     * @param \WP_REST_Request $request
     * @return mixed
     */
    public static function rest($result, $server, $request)
    {
        if ($result !== null || !$request instanceof \WP_REST_Request || $request->get_method() === 'GET' || !self::human() || self::open()) {
            return $result;
        }
        if (did_action('application_password_did_authenticate') > 0) {
            return $result;
        }
        $route = $request->get_route();
        $code = str_starts_with($route, '/wp/v2/plugins') || str_starts_with($route, '/wp/v2/themes');
        $role = str_starts_with($route, '/wp/v2/users') && isset($request['roles']) && array_filter((array) $request['roles'], [self::class, 'privilegedRole']) !== [];
        if (!$code && !$role) {
            return $result;
        }
        self::log('stepup:asked', ['what' => $code ? 'code' : 'role', 'page' => 'rest', 'action' => $route]);

        return new \WP_Error('draco_confirm', __('Confirm it is you first (Draco Insomnis), then try again.', 'draco-insomnis'), ['status' => 403, 'confirm' => self::confirmUrl()]);
    }

    /** Where to go back to after confirming: a page of this dashboard, or the dashboard. */
    public static function back(): string
    {
        // Read as PHP decoded it: Input::get() would strip the %XX of its query.
        $back = isset($_GET['back']) && is_string($_GET['back']) ? esc_url_raw(wp_unslash($_GET['back'])) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- only a place to go back to, checked next
        $safe = $back !== '' ? wp_validate_redirect($back, '') : '';

        return $safe !== '' && str_starts_with($safe, admin_url()) ? $safe : admin_url();
    }

    /** load-…: the posted step, before the page is drawn, so a confirmation can go straight back. */
    public static function handle(): void
    {
        if (Input::method() !== 'POST') {
            return;
        }
        check_admin_referer(self::NONCE);
        $user = wp_get_current_user();
        $result = self::act(Input::post('do'), $user);
        if ($result === 'ok') {
            wp_safe_redirect(self::back());
            exit;
        }
        wp_safe_redirect(add_query_arg('result', $result, self::confirmUrl(self::back())));
        exit;
    }

    /** One step: 'ok', 'sent', 'failed', 'wrong', 'expired', 'tries', 'denied' or 'busy'. */
    public static function act(string $do, \WP_User $user): string
    {
        $userId = (int) $user->ID;
        if ($userId === 0) {
            return 'denied';
        }
        if (Mfa::blockedNow()) {
            return 'busy';
        }
        switch ($do) {
            case 'passkey':
                $challenge = Passkeys::takeChallenge('stepup_' . $userId);
                $got = Passkeys::posted(false);
                $pk = $got !== null ? Passkeys::find($userId, $got['pk_id']) : null;
                if ($challenge === '' || $pk === null) {
                    Mfa::recordFailure();

                    return 'failed';
                }
                $r = Passkeys::webauthn(true)->assert($got['pk_client'], $got['pk_auth'], $got['pk_sig'], $challenge, (string) $pk['key'], (int) $pk['count']);
                if ($r['result'] !== 'ok') {
                    Mfa::recordFailure();

                    return 'failed';
                }
                Passkeys::used($userId, (string) $pk['id'], $r['count'], $r['bs']);
                self::openNow($userId, 'passkey');

                return 'ok';
            case 'app':
                if (PasskeyOnly::on($userId)) {
                    return 'denied';
                }
                if (!AppFactor::enabled($userId) || AppFactor::check($userId, Input::post('code')) === '') {
                    Mfa::recordFailure();

                    return 'wrong';
                }
                self::openNow($userId, 'app');

                return 'ok';
            case 'send':
                if (!self::mayUseEmail($user)) {
                    return 'denied';
                }
                if (Store::bump('draco_stepup_mail_' . $userId, HOUR_IN_SECONDS) > 5) {
                    return 'busy';
                }
                $code = Challenge::newCode();
                update_user_meta($userId, self::META_CODE, ['hash' => Challenge::hash($code), 'at' => time(), 'tries' => 0]);

                return Mfa::send($user, $code, (string) $user->user_email, 'code_change') ? 'sent' : 'failed';
            case 'email':
                if (!self::mayUseEmail($user)) {
                    return 'denied';
                }
                $row = get_user_meta($userId, self::META_CODE, true);
                if (!is_array($row) || time() > (int) ($row['at'] ?? 0) + self::CODE_TTL) {
                    delete_user_meta($userId, self::META_CODE);

                    return 'expired';
                }
                $typed = (string) preg_replace('/\D/', '', Input::post('code'));
                if (!hash_equals((string) $row['hash'], Challenge::hash($typed))) {
                    Mfa::recordFailure();
                    $row['tries'] = (int) ($row['tries'] ?? 0) + 1;
                    if ($row['tries'] >= self::MAX_TRIES) {
                        delete_user_meta($userId, self::META_CODE);

                        return 'tries';
                    }
                    update_user_meta($userId, self::META_CODE, $row);

                    return 'wrong';
                }
                self::openNow($userId, 'email');

                return 'ok';
        }

        return 'failed';
    }

    /** The code by e-mail: only for someone with no passkey and no login app, and only if the site allows it. */
    public static function mayUseEmail(\WP_User $user): bool
    {
        $id = (int) $user->ID;

        return self::withoutPasskey() === 'email' && !(Passkeys::available() && Passkeys::has($id)) && !AppFactor::enabled($id) && !PasskeyOnly::on($id);
    }

    public static function render(): void
    {
        $user = wp_get_current_user();
        Brand::open(__('Confirm it is you', 'draco-insomnis'), sprintf(
            /* translators: %d: minutes */
            __('You are about to change the site\'s code (install, update, activate, edit or delete a plugin or theme) or give someone rights to change the site. Confirm it is you; for the next %d minutes you will not be asked again in this session.', 'draco-insomnis'),
            self::minutes()
        ));
        self::notice(sanitize_key(Input::get('result')));
        Brand::card('lock', __('Confirm', 'draco-insomnis'));
        self::ways($user, static function (string $do): void {
            self::openForm($do);
        }, Input::get('result') === '');
        Brand::cardEnd();
        Brand::close();
    }

    /** What the last step answered. $inline: next to the form, for a card further down a page. */
    public static function notice(string $result, bool $inline = false): void
    {
        $messages = [
            'sent' => ['success', __('We sent you a code by e-mail. It expires in 15 minutes.', 'draco-insomnis')],
            'failed' => ['error', __('The passkey could not be checked. Try again.', 'draco-insomnis')],
            'wrong' => ['error', __('That code is not right.', 'draco-insomnis')],
            'expired' => ['error', __('The code expired. Ask for a new one.', 'draco-insomnis')],
            'tries' => ['error', __('Too many tries. Ask for a new code.', 'draco-insomnis')],
            'busy' => ['error', __('Too many attempts. Try again later.', 'draco-insomnis')],
            'denied' => ['error', __('That way is not available for your account.', 'draco-insomnis')],
        ];
        if (isset($messages[$result])) {
            Brand::notice($messages[$result][0], $messages[$result][1], '', '', $inline);
        }
    }

    /**
     * The ways this person can confirm it is them, each in its own form: the passkey first, then the login
     * app, or a code by e-mail for someone with neither.
     *
     * @param callable(string): void $open prints the <form> of one step of act() and its hidden fields
     * @param bool $auto ask for the passkey as soon as the page opens
     */
    public static function ways(\WP_User $user, callable $open, bool $auto): void
    {
        $id = (int) $user->ID;
        $passkey = Passkeys::available() && Passkeys::has($id);
        $app = AppFactor::enabled($id) && !PasskeyOnly::on($id);
        if ($passkey) {
            $options = Passkeys::webauthn(true)->requestOptions(Passkeys::newChallenge('stepup_' . $id), Passkeys::ids($id));
            $open('passkey');
            echo Passkeys::button('get', $options, __('Confirm with my passkey', 'draco-insomnis'), 'button button-primary', $auto); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Passkeys::button escapes
            echo '</form>';
            wp_register_script('draco-insomnis-passkeys', '', [], DRACO_INSOMNIS_VERSION, true);
            wp_enqueue_script('draco-insomnis-passkeys');
            wp_add_inline_script('draco-insomnis-passkeys', Passkeys::script());
        }
        if ($app) {
            $open('app');
            echo '<p><label for="draco-stepup-app">' . esc_html__('Or a code from your login app (or a backup code)', 'draco-insomnis') . '</label><br><input id="draco-stepup-app" type="text" name="code" inputmode="numeric" autocomplete="one-time-code" class="regular-text"></p>';
            submit_button(__('Confirm', 'draco-insomnis'), $passkey ? 'secondary' : 'primary', 'submit', false);
            echo '</form>';
        }
        if (self::mayUseEmail($user)) {
            echo '<p>' . esc_html__('You have no passkey yet, so we send a code to your e-mail.', 'draco-insomnis') . '</p>';
            $open('send');
            submit_button(__('Send me a code', 'draco-insomnis'), 'secondary', 'submit', false);
            echo '</form>';
            $open('email');
            echo '<p><label for="draco-stepup-code">' . esc_html__('Code from the e-mail', 'draco-insomnis') . '</label><br><input id="draco-stepup-code" type="text" name="code" inputmode="numeric" autocomplete="one-time-code" class="regular-text"></p>';
            submit_button(__('Confirm', 'draco-insomnis'), 'primary', 'submit', false);
            echo '</form>';
        } elseif (!$passkey && !$app) {
            Brand::notice('warning', __('This site asks for a passkey or the login app to change code, and your account has neither. Add a passkey first.', 'draco-insomnis'), admin_url('users.php?page=' . PasskeyScreen::SLUG), __('Add a passkey', 'draco-insomnis'));
        }
        if (!$passkey && Passkeys::available()) {
            echo '<p class="description">' . esc_html__('With a passkey this is one touch: your fingerprint, face or PIN.', 'draco-insomnis') . ' <a href="' . esc_url(admin_url('users.php?page=' . PasskeyScreen::SLUG)) . '">' . esc_html__('Add a passkey', 'draco-insomnis') . '</a></p>';
        }
    }

    private static function openForm(string $do): void
    {
        echo '<form method="post" action="' . esc_url(self::confirmUrl(self::back())) . '" style="margin:0 0 14px">';
        wp_nonce_field(self::NONCE);
        echo '<input type="hidden" name="do" value="' . esc_attr($do) . '">';
    }

    /** @param array<string, mixed> $fields */
    private static function log(string $endpoint, array $fields): void
    {
        $ip = Guard::clientIp();
        Store::ensureTables();
        $user = wp_get_current_user();
        $fields['username'] = $user->ID > 0 ? $user->user_login : '';
        $fields['timestamp'] = time();
        Store::log($ip, $ip, $endpoint, ['score' => 0, 'verdict' => 'human', 'reasons' => ['step_up']], substr(Input::server('HTTP_USER_AGENT'), 0, 255), $fields);
    }
}
