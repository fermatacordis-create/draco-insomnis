<?php

declare(strict_types=1);

namespace DracoInsomnis\Login;

use DracoInsomnis\Input;
use DracoInsomnis\Mail\Template;
use DracoInsomnis\Mail\Transport;
use DracoInsomnis\Shield\Guard;
use DracoInsomnis\Shield\Store;

defined('ABSPATH') || exit;

/**
 * Two-step login: after the right password, a six-digit code sent by e-mail. The WordPress session only
 * starts once the code is right (or the device is trusted).
 *
 * Emergency exit for an owner locked out: define('DRACO_MFA_OFF', true); in wp-config.php. Only someone
 * with access to the server can do that, unlike a "skip" button a thief holding the password could press.
 */
final class Mfa
{
    public const OPTION_ENABLED = 'draco_mfa_enabled';
    public const OPTION_WHO = 'draco_mfa_who';
    /** 'yes': people the site does not require it of may turn it on for themselves. */
    public const OPTION_OPTIONAL = 'draco_mfa_optional';
    public const OPTION_TRUST = 'draco_mfa_trust';
    public const ACTION = 'draco_mfa';
    private const COOKIE = 'draco_mfa_cid';
    private const FAILS = 8;
    private const FAIL_WINDOW = 300;
    private const BLOCK_SECONDS = 900;
    /** Last of all authenticate filters, right after the co-signature (CoSign::PRIORITY). */
    public const PRIORITY = PHP_INT_MAX;

    /**
     * WordPress's own login, after every other check (core, lockout and security plugins): the code
     * step is added only for a user WordPress has already accepted. The session is opened later with
     * WordPress's own functions and the wp_login action, as wp_signon() does.
     *
     * @param \WP_User|\WP_Error|null $user
     * @param string $username
     * @param string $password
     * @return \WP_User|\WP_Error|null
     */
    public static function atAuthenticate($user, $username, $password)
    {
        return $user instanceof \WP_User ? self::afterPassword($user, (string) $password) : $user;
    }

    public static function boot(): void
    {
        // A site that forgets its SMTP must not keep asking for codes that may never arrive.
        add_action('draco_insomnis_mail_forgotten', [self::class, 'switchOff']);
        if (!self::active()) {
            return;
        }
        add_filter('authenticate', [self::class, 'atAuthenticate'], self::PRIORITY, 3);
        add_action('login_form_' . self::ACTION, [self::class, 'page']);
        add_action('login_init', [self::class, 'refuseBlockedIp']);
        add_action('wp_login_failed', [self::class, 'recordFailure']);
        add_action('password_reset', [self::class, 'onPasswordReset']);
        add_action('profile_update', [self::class, 'onProfileUpdate'], 10, 2);
        add_action('clear_auth_cookie', [self::class, 'onLogout']);
        Recovery::register();
        AppScreen::register();
        PasskeyScreen::register();
        AccountCard::register();
        PasskeyLogin::boot();
        ShopLogin::boot();
    }

    /** This address failed too often lately (8 in 5 minutes): refused for 15 minutes. */
    public static function blockedNow(): bool
    {
        return self::ipBlocked();
    }

    /** Someone who can use a passkey as the second step now (docs/adr/0009). */
    private static function passkeyFor(int $userId): bool
    {
        return Passkeys::available() && Passkeys::has($userId);
    }

    public static function active(): bool
    {
        return get_option(self::OPTION_ENABLED, 'no') === 'yes' && !(defined('DRACO_MFA_OFF') && DRACO_MFA_OFF);
    }

    /** Why it cannot be switched on, or '' if it can. */
    public static function blocker(): string
    {
        if (get_option('opnv_login_mfa_enabled', 'no') === 'yes') {
            return __('The e-mail login code of OPNV-WP is already on in this site. Use one of them, not both.', 'draco-insomnis');
        }
        if (!Transport::hasSmtp()) {
            return __('Without SMTP the code may not arrive and you would be locked out. Set up Site mail (SMTP) first.', 'draco-insomnis');
        }

        return '';
    }

    public static function switchOff(): void
    {
        update_option(self::OPTION_ENABLED, 'no');
    }

    public static function requiredFor(\WP_User $user): bool
    {
        $who = (string) get_option(self::OPTION_WHO, 'admins');
        $required = $who === 'all' || user_can($user, 'manage_options') || ($who === 'editors' && user_can($user, 'edit_posts'));

        return (bool) apply_filters('draco_insomnis_mfa_required', $required, $user);
    }

    /** Everyone else may turn the second step on for themselves, with a passkey or the login app. */
    public static function optional(): bool
    {
        return get_option(self::OPTION_OPTIONAL, 'yes') === 'yes';
    }

    /** Not required of this person, but they turned it on: they have a passkey or the login app. */
    public static function chosenBy(\WP_User $user): bool
    {
        return self::optional() && (AppFactor::enabled((int) $user->ID) || Passkeys::has((int) $user->ID));
    }

    /** The login asks this person for the second step: the site requires it, or they chose it. */
    public static function appliesTo(\WP_User $user): bool
    {
        return self::requiredFor($user) || self::chosenBy($user);
    }

    /** This person may set up a passkey or the login app. */
    public static function canEnrol(\WP_User $user): bool
    {
        return self::requiredFor($user) || self::optional();
    }

    /**
     * @param \WP_User|\WP_Error $user
     * @param string $password
     * @return \WP_User|\WP_Error
     */
    public static function afterPassword($user, $password)
    {
        if (!$user instanceof \WP_User) {
            return $user;
        }
        if (self::ipBlocked()) {
            return new \WP_Error('draco_locked', __('Too many attempts. Try again later.', 'draco-insomnis'));
        }
        // This filter runs before WordPress checks the password: without this test any password
        // would earn a code, and the code alone would be enough to get in.
        if (!wp_check_password((string) $password, (string) $user->user_pass, (int) $user->ID)) {
            return $user;
        }
        if (!self::appliesTo($user) || !is_email((string) $user->user_email)) {
            return $user;
        }
        // CoSign must complete first when enabled; never send a code without it.
        $cosignLeft = CoSign::active() && CoSign::requiredFor($user) && !CoSign::satisfiedFor((int) $user->ID);
        if ($cosignLeft && !CoSignMemory::valid($user)) {
            // The co-signature step (CoSign, earlier on this filter) redirects or refuses before this
            // point. Getting here means it did not run (its filter was removed): never let the
            // password alone in. Fails closed.
            return new \WP_Error('draco_cosign_page', __('This account needs a second administrator to co-sign. Log in again.', 'draco-insomnis'));
        }
        // Trusted device skips the e-mail code only — never administrator co-signature.
        // Not for someone who logs in only with a passkey: the device is not the passkey.
        // Nor while the co-signature is remembered: the password alone would then open an administrator's account.
        if (!$cosignLeft && get_option(self::OPTION_TRUST, 'yes') === 'yes' && !PasskeyOnly::on((int) $user->ID) && TrustedDevice::isValid((int) $user->ID)) {
            if (CoSign::satisfiedFor((int) $user->ID)) {
                CoSign::markMfaCompleted((int) $user->ID, true);
            }

            return $user;
        }
        // Login boxes that post by AJAX or REST cannot show the code step.
        if (wp_doing_ajax() || (defined('REST_REQUEST') && REST_REQUEST) || (defined('XMLRPC_REQUEST') && XMLRPC_REQUEST)) {
            /* translators: %s: login page URL */
            return new \WP_Error('draco_mfa_page', sprintf(__('This account needs a code sent by e-mail. Log in from %s to receive it.', 'draco-insomnis'), wp_login_url()));
        }
        $to = isset($_REQUEST['redirect_to']) && is_string($_REQUEST['redirect_to']) ? esc_url_raw(wp_unslash($_REQUEST['redirect_to'])) : ''; // phpcs:ignore WordPress.Security.NonceVerification -- only remembered, validated on use
        Challenge::setRedirect((int) $user->ID, $to);
        self::beginChallenge($user, CoSign::authIdFor((int) $user->ID));
    }

    /**
     * Starts the code step for $user and exits. Used after password and after co-sign. Someone with the
     * login app on is asked for its code first (docs/adr/0003); the e-mail code stays one click away.
     *
     * @param string $authId Shared correlation id from CoSign (empty when CoSign was not used).
     */
    public static function beginChallenge(\WP_User $user, string $authId = ''): void
    {
        if ($authId === '') {
            $authId = CoSign::authIdFor((int) $user->ID);
        }
        // A passkey first (docs/adr/0009), then the app; the e-mail code stays one click away.
        if (self::passkeyFor((int) $user->ID)) {
            self::toCodeStep($user, Challenge::create((int) $user->ID, Challenge::newCode(), $authId, 'passkey'), $authId);
        }
        if (AppFactor::enabled((int) $user->ID) && !AppFactor::loginBlocked((int) $user->ID)) {
            self::toCodeStep($user, Challenge::create((int) $user->ID, Challenge::newCode(), $authId, 'app'), $authId);
        }
        $code = Challenge::newCode();
        $challenge = Challenge::create((int) $user->ID, $code, $authId);
        $sent = self::send($user, $code, Recovery::destination($user));
        if (!$sent && Recovery::useRecovery((int) $user->ID)) {
            $sent = self::send($user, $code, Recovery::destination($user));
        }
        if (!$sent) {
            Challenge::forgetUser((int) $user->ID);
            CoSign::clearSatisfied((int) $user->ID);
            self::auditMfaAfterCosignFail((int) $user->ID);
            wp_die(esc_html__('The login code could not be sent by e-mail. If you own this site and are locked out, add define(\'DRACO_MFA_OFF\', true); to wp-config.php.', 'draco-insomnis'), esc_html__('Login code', 'draco-insomnis'), ['response' => 403]);
        }
        self::toCodeStep($user, $challenge, $authId);
    }

    /**
     * The log line, the challenge cookie and the code screen. Exits.
     *
     * @param array{id: string} $challenge
     */
    private static function toCodeStep(\WP_User $user, array $challenge, string $authId): void
    {
        if ($authId !== '') {
            CoSign::auditEndpoint('login:mfa', $user, [
                'auth_id' => $authId,
                'user_id' => (int) $user->ID,
                'timestamp' => time(),
            ]);
        }
        self::setCookie($challenge['id'], time() + Challenge::TTL);
        wp_safe_redirect(add_query_arg('action', self::ACTION, wp_login_url()));
        exit;
    }

    private static function auditMfaAfterCosignFail(int $userId, string $reason = 'SYSTEM_ERROR'): void
    {
        if (!CoSign::active()) {
            return;
        }
        $ip = Guard::clientIp();
        $ua = Input::server('HTTP_USER_AGENT');
        Store::ensureTables();
        Store::log($ip, $ip, 'login:cosign_failure', ['score' => 0, 'verdict' => 'bot', 'reasons' => ['MFA_FAILED_AFTER_COSIGN']], substr($ua, 0, 255), [
            'auth_id' => CoSign::authIdFor($userId),
            'primary_user_id' => $userId,
            'reason' => $reason,
            'timestamp' => time(),
        ]);
    }

    /** $purpose 'login' for the login step, 'recovery' to confirm a recovery address. */
    public static function send(\WP_User $user, string $code, string $to, string $purpose = 'login'): bool
    {
        if (!is_email($to)) {
            return false;
        }
        $site = wp_specialchars_decode((string) get_bloginfo('name'), ENT_QUOTES);
        $name = wp_specialchars_decode($user->display_name !== '' ? $user->display_name : $user->user_login, ENT_QUOTES);
        /* translators: %s: person's name */
        $hello = sprintf(__('Hello %s,', 'draco-insomnis'), $name);
        if ($purpose === 'guardia_delete') {
            /* translators: %s: site name */
            $subject = sprintf(__('[%s] Code to delete a file for good', 'draco-insomnis'), $site);
            $title = __('Code to delete a file for good', 'draco-insomnis');
            $use = __('Type this code in Vigía to delete the quarantined file for good:', 'draco-insomnis');
            $after = __('It expires in 15 minutes. If you did not ask for this, someone is using your administrator session: log out everywhere and change your password.', 'draco-insomnis');
        } elseif ($purpose === 'guardia_autoblock') {
            /* translators: %s: site name */
            $subject = sprintf(__('[%s] Code to switch on automatic block', 'draco-insomnis'), $site);
            $title = __('Code to switch on automatic block', 'draco-insomnis');
            $use = __('Type this code in Vigía to let Vigía block known web shells by itself:', 'draco-insomnis');
            $after = __('It expires in 15 minutes. If you did not ask for this, someone is using your administrator session: log out everywhere and change your password.', 'draco-insomnis');
        } elseif ($purpose === 'code_change') {
            /* translators: %s: site name */
            $subject = sprintf(__('[%s] Code to change the site\'s code', 'draco-insomnis'), $site);
            $title = __('Code to change the site\'s code', 'draco-insomnis');
            $use = __('Type this code to confirm it is you before installing, updating or editing plugins and themes, or giving someone rights to change the site:', 'draco-insomnis');
            $after = __('It expires in 15 minutes. If you did not ask for this, someone is using your administrator session: log out everywhere and change your password.', 'draco-insomnis');
        } elseif ($purpose === 'recovery') {
            /* translators: %s: site name */
            $subject = sprintf(__('[%s] Confirm your recovery e-mail', 'draco-insomnis'), $site);
            $title = __('Confirm your recovery e-mail', 'draco-insomnis');
            $use = __('Type this code in the recovery e-mail screen to confirm the change:', 'draco-insomnis');
            $after = __('It expires in 15 minutes. If you did not ask for this, someone has access to your account: change your password.', 'draco-insomnis');
        } else {
            /* translators: %s: site name */
            $subject = sprintf(__('[%s] Your login code', 'draco-insomnis'), $site);
            $title = __('Your login code', 'draco-insomnis');
            $use = __('Use this code to finish logging in:', 'draco-insomnis');
            /* translators: %d: minutes */
            $after = sprintf(__('It expires in %d minutes. If you did not try to log in, someone knows your password: change it.', 'draco-insomnis'), (int) (Challenge::TTL / 60));
        }

        return Template::send($to, $subject, "$hello\n\n$use $code\n\n$after", $title, [$hello, $use], ['code' => $code, 'after' => [$after]]);
    }

    /** wp-login.php?action=draco_mfa */
    public static function page(): void
    {
        $errors = new \WP_Error();
        $id = isset($_COOKIE[self::COOKIE]) ? sanitize_key(wp_unslash((string) $_COOKIE[self::COOKIE])) : '';
        $row = Challenge::get($id);
        $info = '';
        if (Input::method() === 'POST') {
            check_admin_referer(self::ACTION);
            if ($row === null) {
                $errors->add('expired', __('The code has expired. Log in again.', 'draco-insomnis'));
            } elseif ($row['factor'] !== 'passkey' && PasskeyOnly::on($row['user_id']) || PasskeyOnly::on($row['user_id']) && (!empty($_POST['resend']) || !empty($_POST['recovery']) || !empty($_POST['use_email']) || !empty($_POST['use_app']))) {
                // Only the passkey: no other way is sent or checked, whatever the form says.
                $errors->add('passkey_only', __('This account confirms only with its passkey.', 'draco-insomnis'));
                $row = Challenge::create($row['user_id'], Challenge::newCode(), $row['auth_id'], 'passkey');
                self::setCookie($row['id'], time() + Challenge::TTL);
            } elseif (!empty($_POST['resend']) || !empty($_POST['recovery']) || !empty($_POST['use_email'])) {
                $user = get_userdata($row['user_id']);
                if (!empty($_POST['recovery']) && !Recovery::useRecovery($row['user_id'])) {
                    $errors->add('recovery', __('The recovery e-mail cannot be used right now. Try again later.', 'draco-insomnis'));
                }
                $code = Challenge::newCode();
                $fresh = Challenge::create($row['user_id'], $code, $row['auth_id']);
                if ($user instanceof \WP_User && self::send($user, $code, Recovery::destination($user))) {
                    self::setCookie($fresh['id'], time() + Challenge::TTL);
                    $row = $fresh;
                    $info = __('A new code is on its way. Check your spam folder too.', 'draco-insomnis');
                } else {
                    $errors->add('mail', __('The code could not be sent again.', 'draco-insomnis'));
                }
            } elseif (!empty($_POST['use_app'])) {
                if (AppFactor::enabled($row['user_id']) && !AppFactor::loginBlocked($row['user_id'])) {
                    $row = Challenge::create($row['user_id'], Challenge::newCode(), $row['auth_id'], 'app');
                    self::setCookie($row['id'], time() + Challenge::TTL);
                } else {
                    $errors->add('app', __('The login app cannot be used right now. Use the code sent by e-mail.', 'draco-insomnis'));
                }
            } elseif (!empty($_POST['use_passkey'])) {
                if (self::passkeyFor($row['user_id'])) {
                    $row = Challenge::create($row['user_id'], Challenge::newCode(), $row['auth_id'], 'passkey');
                    self::setCookie($row['id'], time() + Challenge::TTL);
                }
            } else {
                $result = $row['factor'] === 'app' ? self::checkAppCode($row) : ($row['factor'] === 'passkey' ? self::checkPasskey($row) : Challenge::check($row['id'], Input::postDigits('code')));
                if ($result === 'ok') {
                    Recovery::onCodeAccepted($row['user_id']);
                    self::finish($row['user_id'], !empty($_POST['trust']), !empty($_POST['remember']), (string) ($row['auth_id'] ?? ''));
                }
                self::recordFailure();
                if ($result === 'locked' || $result === 'wrong') {
                    self::auditMfaAfterCosignFail($row['user_id'], 'MFA_FAILED_AFTER_COSIGN');
                    if ($result === 'locked') {
                        CoSign::clearSatisfied($row['user_id']);
                        Challenge::forgetUser($row['user_id']);
                    }
                }
                $messages = [
                    'locked' => __('Too many attempts. Log in again.', 'draco-insomnis'),
                    'app_locked' => __('Too many wrong codes from the app. Ask for the code by e-mail.', 'draco-insomnis'),
                    'passkey_failed' => __('The passkey could not be checked. Try again, or use another way below.', 'draco-insomnis'),
                ];
                $errors->add($result, $messages[$result] ?? __('Wrong code.', 'draco-insomnis'));
                $row = $result === 'locked' ? null : $row;
            }
        }
        if ($row === null && !$errors->has_errors()) {
            wp_safe_redirect(wp_login_url());
            exit;
        }
        $user = $row !== null ? get_userdata($row['user_id']) : null;
        $app = $row !== null && $row['factor'] === 'app';
        $passkey = $row !== null && $row['factor'] === 'passkey';
        if ($info === '' && $app) {
            $info = __('Open your login app and type the six digits it shows.', 'draco-insomnis');
        }
        if ($info === '' && $passkey) {
            $info = __('Use your passkey: your device asks for your fingerprint, face or PIN, or for your security key.', 'draco-insomnis');
        }
        if ($passkey && $row !== null && $user instanceof \WP_User) {
            login_header(__('Login code', 'draco-insomnis'), '<p class="message">' . esc_html($info) . '</p>', $errors);
            self::passkeyForms($row, $user, !$errors->has_errors());
            echo CoSign::exitLinks(false); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped inside
            login_footer();
            exit;
        }
        /* translators: %s: masked e-mail address */
        $message = $info !== '' ? $info : ($user instanceof \WP_User ? sprintf(__('We have sent a 6-digit code to %s. Check your spam folder too.', 'draco-insomnis'), self::mask(Recovery::destination($user))) : '');
        login_header(__('Login code', 'draco-insomnis'), $message !== '' ? '<p class="message">' . esc_html($message) . '</p>' : '', $errors);
        $action = esc_url(add_query_arg('action', self::ACTION, site_url('wp-login.php', 'login_post')));
        $plain = 'margin-top:8px;padding:0 24px;background:none;box-shadow:none;border:0';
        if ($row !== null) {
            echo '<form name="dracomfa" id="loginform" action="' . $action . '" method="post">'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped above
            wp_nonce_field(self::ACTION);
            echo '<p><label for="draco_code">' . ($app ? esc_html__('Code from the app', 'draco-insomnis') : esc_html__('Code', 'draco-insomnis')) . '</label>'
                . '<input type="text" name="code" id="draco_code" class="input" autocomplete="one-time-code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required autofocus></p>';
            if (get_option(self::OPTION_TRUST, 'yes') === 'yes') {
                /* translators: %d: days */
                echo '<p class="forgetmenot"><label><input type="checkbox" name="trust" value="1"> ' . esc_html(sprintf(__('Trust this device for %d days', 'draco-insomnis'), TrustedDevice::DAYS)) . '</label></p>';
            }
            echo '<p class="forgetmenot"><label><input type="checkbox" name="remember" value="1"> ' . esc_html__('Remember me', 'draco-insomnis') . '</label></p>';
            echo '<p class="submit"><input type="submit" class="button button-primary button-large" value="' . esc_attr__('Verify and log in', 'draco-insomnis') . '"></p></form>';
            if ($app) {
                // A backup code, for when the phone is not at hand.
                echo '<form name="dracobackup" action="' . $action . '" method="post" style="' . esc_attr($plain) . '">'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
                wp_nonce_field(self::ACTION);
                echo '<details><summary style="cursor:pointer;color:#2271b1">' . esc_html__('Use a backup code', 'draco-insomnis') . '</summary>'
                    . '<p style="margin-top:8px"><label for="draco_backup">' . esc_html__('Backup code', 'draco-insomnis') . '</label>'
                    . '<input type="text" name="backup" id="draco_backup" class="input" autocomplete="off" autocapitalize="characters" spellcheck="false" maxlength="11" required></p>'
                    . '<p><input type="submit" class="button button-primary" value="' . esc_attr__('Verify and log in', 'draco-insomnis') . '"></p></details></form>';
            }
            echo '<form action="' . $action . '" method="post" style="' . esc_attr($plain) . '">'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
            wp_nonce_field(self::ACTION);
            if ($app) {
                echo '<button type="submit" name="use_email" value="1" class="button-link">' . esc_html__('Send the code by e-mail instead', 'draco-insomnis') . '</button>';
            } else {
                echo '<button type="submit" name="resend" value="1" class="button-link">' . esc_html__('Send the code again', 'draco-insomnis') . '</button>';
                if ($user instanceof \WP_User && Recovery::emails((int) $user->ID) !== [] && !in_array(Recovery::destination($user), Recovery::emails((int) $user->ID), true)) {
                    echo '<br><button type="submit" name="recovery" value="1" class="button-link" style="margin-top:8px">' . esc_html__('I cannot reach this mailbox: use my recovery e-mail', 'draco-insomnis') . '</button>';
                }
                if ($user instanceof \WP_User && AppFactor::enabled((int) $user->ID) && !AppFactor::loginBlocked((int) $user->ID)) {
                    echo '<br><button type="submit" name="use_app" value="1" class="button-link" style="margin-top:8px">' . esc_html__('Use my login app instead', 'draco-insomnis') . '</button>';
                }
            }
            if ($user instanceof \WP_User && self::passkeyFor((int) $user->ID)) {
                echo '<br><button type="submit" name="use_passkey" value="1" class="button-link" style="margin-top:8px">' . esc_html__('Use my passkey instead', 'draco-insomnis') . '</button>';
            }
            echo '</form>';
            self::fileWay($plain);
        }
        echo CoSign::exitLinks($row === null); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped inside
        login_footer();
        exit;
    }

    /**
     * A code from the login app or a backup code: 'ok', 'wrong', 'locked' (this login is over) or
     * 'app_locked' (too many wrong ones for this person: e-mail only for a while).
     *
     * @param array{id: string, user_id: int} $row
     */
    public static function checkAppCode(array $row): string
    {
        $userId = $row['user_id'];
        if (AppFactor::loginBlocked($userId)) {
            return 'app_locked';
        }
        if (!Challenge::countTry($row['id'])) {
            return 'locked';
        }
        $backup = Input::post('backup');
        $ok = $backup !== '' ? AppFactor::useBackup($userId, $backup) : AppFactor::checkApp($userId, Input::postDigits('code'));
        if (!$ok) {
            AppFactor::loginFailed($userId);

            return 'wrong';
        }
        Challenge::delete($row['id']);
        $user = get_userdata($userId);
        if ($backup !== '' && $user instanceof \WP_User) {
            /* translators: %d: backup codes left */
            AppFactor::tell($user, 'backup_used', sprintf(__('A backup code was used to log in to your account. Backup codes left: %d.', 'draco-insomnis'), AppFactor::remaining($userId)));
        }

        return 'ok';
    }

    /**
     * The second step with a passkey: the button (started at once the first time), the usual check boxes,
     * and the other ways in under it.
     *
     * @param array{id: string, user_id: int} $row
     */
    private static function passkeyForms(array $row, \WP_User $user, bool $auto): void
    {
        $action = esc_url(add_query_arg('action', self::ACTION, site_url('wp-login.php', 'login_post')));
        $options = Passkeys::webauthn(false)->requestOptions(Passkeys::newChallenge('mfa_' . $row['id']), Passkeys::ids((int) $user->ID));
        echo '<form name="dracopasskey" id="loginform" action="' . $action . '" method="post">'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped above
        wp_nonce_field(self::ACTION);
        if (get_option(self::OPTION_TRUST, 'yes') === 'yes') {
            /* translators: %d: days */
            echo '<p class="forgetmenot"><label><input type="checkbox" name="trust" value="1"> ' . esc_html(sprintf(__('Trust this device for %d days', 'draco-insomnis'), TrustedDevice::DAYS)) . '</label></p>';
        }
        echo '<p class="forgetmenot"><label><input type="checkbox" name="remember" value="1"> ' . esc_html__('Remember me', 'draco-insomnis') . '</label></p>';
        echo '<div class="submit" style="clear:both;padding-top:8px">' . Passkeys::button('get', $options, __('Use my passkey', 'draco-insomnis'), 'button button-primary button-large', $auto) . '</div></form>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Passkeys::button escapes
        if (PasskeyOnly::on((int) $user->ID)) {
            echo '<p style="margin-top:8px;padding:0 24px">' . esc_html(__('This account confirms only with its passkey.', 'draco-insomnis')) . '</p>';
        } else {
            echo '<form action="' . $action . '" method="post" style="margin-top:8px;padding:0 24px;background:none;box-shadow:none;border:0">'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped above
            wp_nonce_field(self::ACTION);
            if (AppFactor::enabled((int) $user->ID) && !AppFactor::loginBlocked((int) $user->ID)) {
                echo '<button type="submit" name="use_app" value="1" class="button-link">' . esc_html__('Use my login app instead', 'draco-insomnis') . '</button><br>';
            }
            echo '<button type="submit" name="use_email" value="1" class="button-link" style="margin-top:8px">' . esc_html__('Send the code by e-mail instead', 'draco-insomnis') . '</button></form>';
        }
        self::fileWay('margin-top:8px;padding:0 24px');
        echo '<script>' . Passkeys::script() . '</script>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- a fixed script
    }

    /** The last way back, under the others: a file uploaded to the server (docs/adr/0018). */
    private static function fileWay(string $style): void
    {
        $link = RecoveryFile::link();
        if ($link !== '') {
            echo '<p style="' . esc_attr($style) . ';font-size:13px">' . $link . '</p>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped inside
        }
    }

    /**
     * A passkey at the second step: 'ok', 'passkey_failed' or 'locked' (this login is over).
     *
     * @param array{id: string, user_id: int} $row
     */
    public static function checkPasskey(array $row): string
    {
        $userId = $row['user_id'];
        if (!Challenge::countTry($row['id'])) {
            return 'locked';
        }
        $challenge = Passkeys::takeChallenge('mfa_' . $row['id']);
        $got = Passkeys::posted(false);
        $pk = $got === null ? null : Passkeys::find($userId, $got['pk_id']);
        if ($challenge === '' || $pk === null || $got === null) {
            return 'passkey_failed';
        }
        $r = Passkeys::webauthn(false)->assert($got['pk_client'], $got['pk_auth'], $got['pk_sig'], $challenge, (string) $pk['key'], (int) $pk['count']);
        $user = get_userdata($userId);
        if ($r['result'] !== 'ok') {
            if ($user instanceof \WP_User) {
                CoSign::auditEndpoint('login:passkey_refused', $user, ['user_id' => $userId, 'reason' => $r['result'], 'timestamp' => time()]);
                if ($r['result'] === 'counter') {
                    /* translators: %s: name of the passkey */
                    AppFactor::tell($user, 'passkey_copied', sprintf(__('The passkey «%s» was refused at login: its counter went back, which happens when a key was copied. If you did not restore a device, remove that passkey and change your password.', 'draco-insomnis'), (string) $pk['name']));
                }
            }

            return 'passkey_failed';
        }
        Passkeys::used($userId, (string) $pk['id'], $r['count'], $r['bs']);
        Challenge::delete($row['id']);

        return 'ok';
    }

    private static function finish(int $userId, bool $trust, bool $remember, string $authId = ''): void
    {
        self::setCookie('', time() - YEAR_IN_SECONDS);
        if ($trust && get_option(self::OPTION_TRUST, 'yes') === 'yes') {
            TrustedDevice::issue($userId);
        }
        if ($authId === '') {
            $authId = CoSign::authIdFor($userId);
        }
        // login:session immediately before the WordPress cookie (auth_id links Cosign → MFA → session).
        if (CoSign::satisfiedFor($userId)) {
            CoSign::markMfaCompleted($userId, true);
        } elseif ($authId !== '') {
            $user = get_userdata($userId);
            if ($user instanceof \WP_User) {
                CoSign::auditEndpoint('login:session', $user, [
                    'auth_id' => $authId,
                    'user_id' => $userId,
                    'timestamp' => time(),
                ]);
            }
        }
        wp_set_current_user($userId);
        wp_set_auth_cookie($userId, $remember, is_ssl());
        $user = get_userdata($userId);
        if ($user instanceof \WP_User) {
            do_action('wp_login', $user->user_login, $user); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- WordPress's own hook, fired as wp_signon() would.
        }
        $to = Challenge::takeRedirect($userId);
        wp_safe_redirect($to !== '' ? $to : admin_url());
        exit;
    }

    public static function mask(string $email): string
    {
        if (!is_email($email)) {
            return '';
        }
        [$local, $domain] = explode('@', strtolower($email), 2);
        $keep = min(2, max(1, intdiv(strlen($local), 2)));

        return substr($local, 0, $keep) . str_repeat('*', max(1, strlen($local) - $keep)) . '@' . $domain;
    }

    public static function recordFailure(): void
    {
        $key = 'draco_login_fail_' . md5(Guard::clientIp());
        $hits = Store::bump($key, self::FAIL_WINDOW);
        if ($hits >= self::FAILS) {
            set_transient('draco_login_block_' . md5(Guard::clientIp()), 1, self::BLOCK_SECONDS);
        }
    }

    private static function ipBlocked(): bool
    {
        return (bool) get_transient('draco_login_block_' . md5(Guard::clientIp()));
    }

    public static function refuseBlockedIp(): void
    {
        if (self::ipBlocked()) {
            wp_die(esc_html__('Too many attempts. Try again later.', 'draco-insomnis'), esc_html__('Access restricted', 'draco-insomnis'), ['response' => 403]);
        }
    }

    /** @param \WP_User $user */
    public static function onPasswordReset($user): void
    {
        if ($user instanceof \WP_User) {
            TrustedDevice::revokeAll((int) $user->ID);
            Challenge::forgetUser((int) $user->ID);
        }
    }

    /** @param \WP_User|array<string, mixed>|null $old */
    public static function onProfileUpdate(int $userId, $old = null): void
    {
        $user = get_userdata($userId);
        $before = $old instanceof \WP_User ? (string) $old->user_email : (is_array($old) ? (string) ($old['user_email'] ?? '') : '');
        if ($user instanceof \WP_User && $before !== '' && $before !== (string) $user->user_email) {
            TrustedDevice::revokeAll($userId);
            Challenge::forgetUser($userId);
        }
    }

    public static function onLogout(): void
    {
        $id = get_current_user_id();
        if ($id > 0) {
            Challenge::forgetUser($id);
        }
    }

    private static function setCookie(string $value, int $expires): void
    {
        if (!headers_sent()) {
            setcookie(self::COOKIE, $value, ['expires' => $expires, 'path' => COOKIEPATH ?: '/', 'domain' => COOKIE_DOMAIN ?: '', 'secure' => is_ssl(), 'httponly' => true, 'samesite' => 'Lax']);
        }
    }
}
