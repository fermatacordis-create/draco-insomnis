<?php

declare(strict_types=1);

namespace DracoInsomnis\Login;

use DracoInsomnis\Input;
use DracoInsomnis\Mail\Template;
use DracoInsomnis\Shield\Guard;
use DracoInsomnis\Shield\Store;

defined('ABSPATH') || exit;

/**
 * Getting back in by uploading a file to the server (docs/adr/0018).
 *
 * Someone who lost their passkey, login app and mailbox asks for a file on wp-login.php, uploads it next to
 * wp-config.php and is let in once, for 15 minutes, to add a new passkey and, if needed, a new password.
 * Whoever can write there already controls the site, so this opens nothing new; unlike the DRACO_*_OFF
 * switches it lets in one person, once, and leaves nothing switched off.
 *
 * The owner's decisions (2026-12-11): the file is enough, no password; on by default; approved privileged
 * accounts only; 15 minutes to upload and 15 minutes of session.
 */
final class RecoveryFile
{
    public const OPTION = 'draco_recovery_file';
    public const ACTION = 'draco_recovery_file';
    /** Unix time when the recovery session ends, and the file name if the host would not let Draco delete it. */
    public const META_SESSION = '_draco_rfile_session';
    public const SESSION = 900;
    public const MAX_TRIES = 5;
    public const PER_USER_HOUR = 3;
    public const PER_SITE_HOUR = 10;
    private const COOKIE = 'draco_rfile';
    private const KEY = 'draco_rfile_';

    public static function enabled(): bool
    {
        return get_option(self::OPTION, 'yes') === 'yes';
    }

    public static function register(): void
    {
        if (!self::enabled()) {
            return;
        }
        add_action('login_form_' . self::ACTION, [self::class, 'page']);
        add_action('login_footer', [self::class, 'footerLink']);
        add_action('admin_init', [self::class, 'confine'], 1);
        add_filter('rest_authentication_errors', [self::class, 'noRest'], 99);
        add_action('admin_notices', [self::class, 'banner']);
        add_action('wp_logout', [self::class, 'onLogout'], 10, 1);
    }

    /** Who may get back in this way: privileged accounts the account lock approves (decision 3). */
    public static function eligible(\WP_User $user): bool
    {
        return AccountLock::privileged($user) && (!AccountLock::active() || AccountLock::approved($user));
    }

    /** The folder of wp-config.php: never one the site writes to by itself, such as uploads. */
    public static function folder(): string
    {
        if (is_file(ABSPATH . 'wp-config.php')) {
            return ABSPATH;
        }

        return is_file(dirname(ABSPATH) . '/wp-config.php') ? trailingslashit(dirname(ABSPATH)) : ABSPATH;
    }

    public static function url(): string
    {
        return add_query_arg('action', self::ACTION, wp_login_url());
    }

    /** The way back, under the other ones on the second-step screen. */
    public static function link(): string
    {
        if (!self::enabled()) {
            return '';
        }

        return '<a href="' . esc_url(self::url()) . '">' . esc_html__('I have lost every way in, but I can upload files to the server', 'draco-insomnis') . '</a>';
    }

    /** Under the login box, next to «Lost your password?». */
    public static function footerLink(): void
    {
        $action = Input::get('action');
        if ($action !== '' && $action !== 'login') {
            return;
        }
        echo '<p class="draco-rfile-link" style="text-align:center;margin:12px 0 0;font-size:13px">' . self::link() . '</p>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped inside
    }

    /** wp-login.php?action=draco_recovery_file */
    public static function page(): void
    {
        $errors = new \WP_Error();
        $rid = isset($_COOKIE[self::COOKIE]) ? sanitize_key(wp_unslash((string) $_COOKIE[self::COOKIE])) : '';
        $row = $rid !== '' ? self::get($rid) : null;
        $code = '';
        if (Input::method() === 'POST') {
            check_admin_referer(self::ACTION);
            if (Input::post('step') === 'ask') {
                [$result, $rid, $row, $code] = self::ask(Input::post('who'));
                if ($result !== 'ok') {
                    $errors->add($result, self::message($result));
                }
            } elseif (Input::post('step') === 'check') {
                $result = $row === null ? 'expired' : self::check($rid, $row);
                if ($result === 'ok') {
                    self::finish($rid, (array) $row);
                }
                $errors->add($result, self::message($result));
                $row = in_array($result, ['expired', 'locked', 'frozen'], true) ? null : self::get($rid);
            } elseif (Input::post('step') === 'cancel') {
                self::forget($rid);
                $row = null;
            }
        }
        login_header(__('Get back in with a file', 'draco-insomnis'), '', $errors);
        $action = esc_url(add_query_arg('action', self::ACTION, site_url('wp-login.php', 'login_post')));
        if ($row === null) {
            self::askForm($action);
        } else {
            self::fileForm($action, $row, $code);
        }
        echo CoSign::exitLinks(false); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped inside
        login_footer();
        exit;
    }

    private static function askForm(string $action): void
    {
        echo '<form id="loginform" action="' . $action . '" method="post">'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped by the caller
        wp_nonce_field(self::ACTION);
        echo '<input type="hidden" name="step" value="ask">';
        echo '<p>' . esc_html__('For administrators who lost their passkey, their login app and their e-mail. If you can upload files to this site\'s server (FTP or the hosting file manager), Draco gives you a file to upload, and then lets you in once to set up a new passkey.', 'draco-insomnis') . '</p>';
        echo '<p style="margin-top:12px"><label for="draco_rfile_who">' . esc_html__('Username or e-mail', 'draco-insomnis') . '</label>'
            . '<input type="text" name="who" id="draco_rfile_who" class="input" autocomplete="username" required autofocus></p>';
        echo '<p class="submit"><input type="submit" class="button button-primary button-large" value="' . esc_attr__('Give me the file', 'draco-insomnis') . '"></p></form>';
    }

    /** @param array{fid: string, at: int} $row */
    private static function fileForm(string $action, array $row, string $code): void
    {
        $name = RecoveryFileCheck::fileName($row['fid']);
        $until = wp_date((string) get_option('time_format', 'H:i'), (int) $row['at'] + RecoveryFileCheck::TTL);
        echo '<div id="loginform" style="padding-bottom:16px">';
        echo '<ol style="margin:0 0 0 18px">';
        if ($code !== '') {
            $content = RecoveryFileCheck::content($code);
            echo '<li>' . esc_html__('Download this file, without changing its name or its content:', 'draco-insomnis')
                . '<br><a class="button" style="margin:8px 0" download="' . esc_attr($name) . '" href="data:text/plain;base64,' . esc_attr(base64_encode($content)) . '">' . esc_html($name) . '</a>'
                . '<br><small>' . esc_html__('Or create it yourself with exactly this line:', 'draco-insomnis') . '</small>'
                . '<textarea readonly rows="4" style="width:100%;font:12px monospace" onclick="this.select()">' . esc_textarea($content) . '</textarea>'
                . '<small>' . esc_html__('This line is shown only once. If you leave this page, ask for a new file.', 'draco-insomnis') . '</small></li>';
        } else {
            /* translators: %s: file name */
            echo '<li>' . esc_html(sprintf(__('Upload the file %s you downloaded.', 'draco-insomnis'), $name)) . '</li>';
        }
        echo '<li>' . esc_html__('Upload it with FTP or the hosting file manager to the folder that holds wp-config.php. Not to wp-content or uploads.', 'draco-insomnis') . '</li>';
        /* translators: %s: time */
        echo '<li>' . esc_html(sprintf(__('Do it before %s, then press the button.', 'draco-insomnis'), $until)) . '</li></ol>';
        echo '<form action="' . $action . '" method="post" style="margin-top:12px;padding:0;box-shadow:none;border:0">'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped by the caller
        wp_nonce_field(self::ACTION);
        echo '<input type="hidden" name="step" value="check"><input type="submit" class="button button-primary button-large" value="' . esc_attr__('I have uploaded it', 'draco-insomnis') . '"></form>';
        echo '<form action="' . $action . '" method="post" style="margin-top:8px;padding:0;box-shadow:none;border:0">'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped by the caller
        wp_nonce_field(self::ACTION);
        echo '<input type="hidden" name="step" value="cancel"><button type="submit" class="button-link">' . esc_html__('Start again', 'draco-insomnis') . '</button></form></div>';
    }

    /**
     * A new request. Everyone who asks gets a file, so the screen does not tell which accounts exist: one
     * asked for an account that cannot use this way never works.
     *
     * @return array{0: string, 1: string, 2: array<string, mixed>|null, 3: string} [result, request id, row, code]
     */
    public static function ask(string $who): array
    {
        $who = trim($who);
        if ($who === '') {
            return ['empty', '', null, ''];
        }
        if (Store::bump(self::KEY . 'site', HOUR_IN_SECONDS) > self::PER_SITE_HOUR
            || Store::bump(self::KEY . 'u_' . md5(strtolower($who)), HOUR_IN_SECONDS) > self::PER_USER_HOUR) {
            return ['busy', '', null, ''];
        }
        $user = is_email($who) ? get_user_by('email', $who) : get_user_by('login', $who);
        $userId = $user instanceof \WP_User && self::eligible($user) ? (int) $user->ID : 0;
        $rid = bin2hex(random_bytes(16));
        $code = RecoveryFileCheck::newCode();
        $row = ['user_id' => $userId, 'fid' => RecoveryFileCheck::newId(), 'hash' => self::hash($code), 'at' => time(), 'tries' => 0, 'ip' => Guard::clientIp()];
        set_transient(self::KEY . $rid, $row, RecoveryFileCheck::TTL + 60);
        self::setCookie($rid, time() + RecoveryFileCheck::TTL + 60);
        self::log('login:recovery_file_asked', $user instanceof \WP_User ? $user : null, ['user_id' => $userId]);

        return ['ok', $rid, $row, $code];
    }

    /**
     * Checks the uploaded file against request $rid: 'ok', 'missing', 'not_plain', 'too_big', 'old', 'late',
     * 'bad_content', 'wrong', 'expired' or 'locked'.
     *
     * @param array<string, mixed> $row
     */
    public static function check(string $rid, array $row): string
    {
        if (time() > (int) $row['at'] + RecoveryFileCheck::TTL) {
            self::forget($rid);

            return 'expired';
        }
        $row['tries'] = (int) $row['tries'] + 1;
        [$result, $code] = RecoveryFileCheck::read(self::folder(), (string) $row['fid'], (int) $row['at'], time());
        if ($result === 'ok' && ((int) $row['user_id'] === 0 || !hash_equals((string) $row['hash'], self::hash($code)))) {
            $result = 'wrong';
        }
        if ($result === 'ok') {
            $user = get_userdata((int) $row['user_id']);
            if (!$user instanceof \WP_User || !self::eligible($user)) {
                $result = 'wrong';
            } elseif (AccountLock::active() && AccountLock::frozen() !== '') {
                RecoveryFileCheck::remove(self::folder(), (string) $row['fid']);
                self::forget($rid);

                return 'frozen';
            }
        }
        if ($result === 'ok') {
            return 'ok';
        }
        Mfa::recordFailure();
        if ($row['tries'] >= self::MAX_TRIES) {
            self::forget($rid);

            return 'locked';
        }
        set_transient(self::KEY . $rid, $row, max(60, (int) $row['at'] + RecoveryFileCheck::TTL + 60 - time()));

        return $result;
    }

    /**
     * In, once: the file goes, everyone who should know is told, and a 15-minute session starts that only
     * reaches the screens to set up a passkey, the login app and a new password. Exits.
     *
     * @param array<string, mixed> $row
     */
    private static function finish(string $rid, array $row): void
    {
        $userId = (int) $row['user_id'];
        $user = get_userdata($userId);
        self::forget($rid);
        $name = RecoveryFileCheck::fileName((string) $row['fid']);
        $removed = RecoveryFileCheck::remove(self::folder(), (string) $row['fid']);
        if (!$user instanceof \WP_User) {
            wp_safe_redirect(wp_login_url());
            exit;
        }
        update_user_meta($userId, self::META_SESSION, ['until' => time() + self::SESSION, 'left' => $removed ? '' : $name, 'since' => time()]);
        Challenge::forgetUser($userId);
        self::tell($user);
        self::log('login:recovery_file_used', $user, ['user_id' => $userId, 'file_removed' => $removed]);
        $short = static fn (): int => self::SESSION;
        add_filter('auth_cookie_expiration', $short, PHP_INT_MAX);
        wp_set_current_user($userId);
        wp_set_auth_cookie($userId, false, is_ssl());
        remove_filter('auth_cookie_expiration', $short, PHP_INT_MAX);
        do_action('wp_login', $user->user_login, $user); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- WordPress's own hook, fired as wp_signon() would.
        wp_safe_redirect(self::startPage());
        exit;
    }

    /**
     * Where the recovery session starts: a new passkey when the second step is on and this site can take
     * one (the screen exists only then), else the profile, for a new password.
     */
    public static function startPage(): string
    {
        return Mfa::active() && Passkeys::available() ? admin_url('users.php?page=' . PasskeyScreen::SLUG) : admin_url('profile.php');
    }

    /** @return array{until: int, left: string}|null */
    public static function session(int $userId): ?array
    {
        $s = get_user_meta($userId, self::META_SESSION, true);

        return is_array($s) && isset($s['until']) ? ['until' => (int) $s['until'], 'left' => (string) ($s['left'] ?? '')] : null;
    }

    /** The saves of those screens: Passkeys, Login app and Recovery e-mail (not the resets, which act on other people). */
    private const SAVES = ['draco_passkeys', 'draco_login_app', 'draco_recovery'];

    /** Whether $page (pagenow), with ?page=$sub or admin-post's $action, may be used during a recovery session. */
    public static function allowed(string $page, string $sub, string $action = ''): bool
    {
        if ($page === 'profile.php') {
            return true;
        }
        if ($page === 'admin-post.php') {
            return in_array($action, self::SAVES, true);
        }

        return $page === 'users.php' && in_array($sub, [PasskeyScreen::SLUG, AppScreen::SLUG, Recovery::SLUG], true);
    }

    /** admin_init: inside a recovery session, only the screens to set up a way in; after it, out. */
    public static function confine(): void
    {
        $userId = get_current_user_id();
        $s = $userId > 0 ? self::session($userId) : null;
        if ($s === null) {
            return;
        }
        if (time() >= $s['until']) {
            // wp_logout ends the recovery (onLogout): every session opened during it goes too.
            wp_logout();
            wp_safe_redirect(wp_login_url());
            exit;
        }
        if (wp_doing_ajax()) {
            wp_die('', '', ['response' => 403]);
        }
        global $pagenow;
        $action = Input::post('action') !== '' ? Input::post('action') : Input::get('action');
        if (!self::allowed((string) $pagenow, Input::get('page'), $action)) {
            wp_safe_redirect(self::startPage());
            exit;
        }
    }

    /**
     * No REST API with a recovery session: it could install plugins or create users.
     *
     * @param \WP_Error|null|true $result
     * @return \WP_Error|null|true
     */
    public static function noRest($result)
    {
        $userId = get_current_user_id();
        if ($result === null && $userId > 0 && self::session($userId) !== null) {
            return new \WP_Error('draco_recovery_session', __('Not during a recovery session.', 'draco-insomnis'), ['status' => 403]);
        }

        return $result;
    }

    public static function banner(): void
    {
        $s = self::session(get_current_user_id());
        if ($s === null) {
            return;
        }
        $until = wp_date((string) get_option('time_format', 'H:i'), $s['until']);
        /* translators: %s: time */
        $text = sprintf(__('You got back in with a file. Until %s you can only add a passkey or the login app, and change your password in your profile. Then log in as usual.', 'draco-insomnis'), $until);
        echo '<div class="notice notice-warning"><p>' . esc_html($text) . '</p>';
        if ($s['left'] !== '') {
            /* translators: %s: file name */
            echo '<p><strong>' . esc_html(sprintf(__('This host did not let Draco delete %s: delete it from the server now. It cannot be used again.', 'draco-insomnis'), $s['left'])) . '</strong></p>';
        }
        echo '</div>';
    }

    /**
     * wp_logout: the recovery session ends, and with it every session of the account opened since it
     * began (a new password re-issues the cookie; none of them was co-signed or passed the second
     * step). Sessions from before the recovery stay. Not on clear_auth_cookie: WordPress clears and
     * re-issues the cookie when the password changes, which must not lift the confinement.
     *
     * @param int|mixed $userId
     */
    public static function onLogout($userId = 0): void
    {
        $id = is_numeric($userId) && (int) $userId > 0 ? (int) $userId : get_current_user_id();
        $s = $id > 0 ? get_user_meta($id, self::META_SESSION, true) : null;
        if (!is_array($s)) {
            return;
        }
        delete_user_meta($id, self::META_SESSION);
        $since = (int) ($s['since'] ?? ((int) ($s['until'] ?? 0) - self::SESSION));
        $manager = \WP_Session_Tokens::get_instance($id);
        if (!$manager instanceof \WP_User_Meta_Session_Tokens) {
            // Another session store: it cannot be told which sessions began during the recovery.
            $manager->destroy_all();

            return;
        }
        $all = get_user_meta($id, 'session_tokens', true);
        if (!is_array($all)) {
            return;
        }
        $keep = array_filter($all, static fn ($session): bool => is_array($session) && (int) ($session['login'] ?? 0) < $since);
        if (count($keep) !== count($all)) {
            $keep === [] ? delete_user_meta($id, 'session_tokens') : update_user_meta($id, 'session_tokens', $keep);
        }
    }

    /** The person and every administrator who counts are told. */
    private static function tell(\WP_User $user): void
    {
        $site = wp_specialchars_decode((string) get_bloginfo('name'), ENT_QUOTES);
        $name = wp_specialchars_decode($user->display_name !== '' ? $user->display_name : $user->user_login, ENT_QUOTES);
        /* translators: %s: site name */
        $subject = sprintf(__('[%s] Someone got back in by uploading a file to the server', 'draco-insomnis'), $site);
        $title = __('Back in with a file on the server', 'draco-insomnis');
        /* translators: 1: person's name, 2: date and time, 3: IP address */
        $what = sprintf(__('%1$s got back in to the site by uploading a recovery file to the server, at %2$s, from %3$s. They have 15 minutes to set up a new passkey.', 'draco-insomnis'), $name, wp_date('Y-m-d H:i'), Guard::clientIp());
        $after = __('If nobody you know did this, someone can write files on your server: change the hosting and FTP passwords, and look at Vigía.', 'draco-insomnis');
        $to = [(string) $user->user_email];
        foreach (Recovery::emails((int) $user->ID) as $email) {
            $to[] = $email;
        }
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
            Template::send($email, $subject, "$what\n\n$after", $title, [$what], ['after' => [$after]]);
        }
    }

    /** @param array<string, mixed> $fields */
    private static function log(string $endpoint, ?\WP_User $user, array $fields): void
    {
        $ip = Guard::clientIp();
        Store::ensureTables();
        $fields['username'] = $user instanceof \WP_User ? $user->user_login : '';
        $fields['timestamp'] = time();
        Store::log($ip, $ip, $endpoint, ['score' => 0, 'verdict' => 'human', 'reasons' => ['recovery_file']], substr(Input::server('HTTP_USER_AGENT'), 0, 255), $fields);
    }

    /** @return array<string, mixed>|null */
    private static function get(string $rid): ?array
    {
        if (preg_match('/^[a-f0-9]{32}$/', $rid) !== 1) {
            return null;
        }
        $row = get_transient(self::KEY . $rid);

        return is_array($row) && isset($row['fid'], $row['hash'], $row['at']) ? $row : null;
    }

    private static function forget(string $rid): void
    {
        if ($rid !== '') {
            delete_transient(self::KEY . $rid);
        }
        self::setCookie('', time() - YEAR_IN_SECONDS);
    }

    private static function hash(string $code): string
    {
        return hash_hmac('sha256', 'recovery-file|' . $code, wp_salt('auth'));
    }

    private static function message(string $result): string
    {
        $messages = [
            'empty' => __('Type your username or e-mail.', 'draco-insomnis'),
            'busy' => __('Too many requests. Try again in an hour.', 'draco-insomnis'),
            'missing' => __('The file is not there yet. Check its name and that it is in the folder of wp-config.php.', 'draco-insomnis'),
            'not_plain' => __('That is not a plain file. Upload the file itself, not a link.', 'draco-insomnis'),
            'too_big' => __('That file is not the one Draco gave you.', 'draco-insomnis'),
            'bad_content' => __('That file is not the one Draco gave you. Upload it again without changing it.', 'draco-insomnis'),
            'old' => __('That file was there before you asked. Upload the new one.', 'draco-insomnis'),
            'late' => __('The time is over. Start again.', 'draco-insomnis'),
            'wrong' => __('This file does not let anyone in. If you typed the right account, it may not be allowed to use this way: ask another administrator.', 'draco-insomnis'),
            'expired' => __('The time is over. Start again.', 'draco-insomnis'),
            'locked' => __('Too many tries. Start again.', 'draco-insomnis'),
            'frozen' => __('The privileged accounts lock is frozen, so nobody can act. Add define(\'DRACO_LOCK_OFF\', true); to wp-config.php, log in, unfreeze it and remove the line.', 'draco-insomnis'),
        ];

        return $messages[$result] ?? '';
    }

    private static function setCookie(string $value, int $expires): void
    {
        if (!headers_sent()) {
            setcookie(self::COOKIE, $value, ['expires' => $expires, 'path' => COOKIEPATH ?: '/', 'domain' => COOKIE_DOMAIN ?: '', 'secure' => is_ssl(), 'httponly' => true, 'samesite' => 'Strict']);
        }
    }
}
