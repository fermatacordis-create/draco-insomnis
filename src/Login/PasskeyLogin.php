<?php

declare(strict_types=1);

namespace DracoInsomnis\Login;

use DracoInsomnis\Input;

defined('ABSPATH') || exit;

/**
 * «Log in with a passkey» (docs/adr/0009): no username, no password. The browser offers this site's
 * passkeys, the person unlocks one with their fingerprint, face or PIN (user verification is required),
 * and the passkey's handle finds the account. It counts as both steps.
 *
 * It goes through WordPress's own login (the authenticate filter, wp_signon), so the session, «Remember
 * me», the wp_login action and other plugins' checks are as usual. What Draco adds around the login
 * still applies: an address blocked for failures is refused, an account the lock refuses is refused, and
 * an account that needs a co-signature goes to it next (CoSign runs last, knows the passkey was checked
 * and opens the session itself once somebody has co-signed): the password is never asked.
 */
final class PasskeyLogin
{
    public const OPTION = 'draco_passkey_login';
    private const COOKIE = 'draco_pkl';
    public const NONCE = 'draco_pk_login';
    /** Before Draco's own steps (co-sign and the second step run last), after WordPress's password check. */
    private const PRIORITY = 30;

    /** The account this very request proved with a passkey, 0 when none. */
    private static int $proven = 0;

    public static function boot(): void
    {
        if (!self::enabled()) {
            return;
        }
        add_action('login_init', [self::class, 'cookie']);
        add_action('login_form', [self::class, 'button']);
        add_filter('authenticate', [self::class, 'authenticate'], self::PRIORITY, 3);
    }

    public static function enabled(): bool
    {
        return get_option(self::OPTION, 'yes') === 'yes' && Mfa::active() && Passkeys::available();
    }

    /** A random id for this browser's challenge, set before the page is sent. */
    public static function cookie(): void
    {
        if (self::cid() === '' && !headers_sent()) {
            $id = bin2hex(random_bytes(16));
            setcookie(self::COOKIE, $id, ['expires' => 0, 'path' => (string) (defined('COOKIEPATH') ? COOKIEPATH : '/'), 'domain' => (string) (defined('COOKIE_DOMAIN') ? COOKIE_DOMAIN : ''), 'secure' => is_ssl(), 'httponly' => true, 'samesite' => 'Lax']);
            $_COOKIE[self::COOKIE] = $id;
        }
    }

    public static function cid(): string
    {
        $id = isset($_COOKIE[self::COOKIE]) ? sanitize_key(wp_unslash((string) $_COOKIE[self::COOKIE])) : '';

        return preg_match('/^[a-f0-9]{32}$/', $id) === 1 ? $id : '';
    }

    /** Under the password field: a line and the button. The script fills hidden fields and sends the form. */
    public static function button(): void
    {
        $cid = self::cid();
        if ($cid === '' || Input::get('action') !== '' && Input::get('action') !== 'login') {
            return;
        }
        $options = Passkeys::webauthn(true)->requestOptions(Passkeys::newChallenge('login_' . $cid), []);
        echo '<input type="hidden" name="draco_pk_login" value="' . esc_attr(wp_create_nonce(self::NONCE)) . '" disabled>';
        echo '<div class="draco-pk-login" style="clear:both;padding-top:16px;margin-top:16px;border-top:1px solid #dcdcde;text-align:center">';
        echo Passkeys::button('get', $options, __('Log in with a passkey', 'draco-insomnis'), 'button button-secondary button-large'); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Passkeys::button escapes
        echo '<style>.draco-pk-login .button{width:100%;justify-content:center}</style></div>';
        // Under «Log In» (login_form runs before it); the nonce field only travels with a passkey.
        echo '<script>(function(){var d=document.currentScript.previousElementSibling;document.addEventListener("DOMContentLoaded",function(){if(d&&d.parentNode){d.parentNode.appendChild(d);}});})();'
            . 'document.addEventListener("click",function(e){var t=e.target.closest&&e.target.closest("[data-draco-passkey]");if(t&&t.form){var n=t.form.querySelector("input[name=draco_pk_login]");if(n){n.disabled=false;}}},true);' . Passkeys::script() . '</script>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- a fixed script
    }

    /** Whether this request proved $userId with a passkey. Not a cookie nor a stored flag: it ends with the request. */
    public static function proven(int $userId): bool
    {
        return $userId > 0 && self::$proven === $userId;
    }

    /**
     * @param \WP_User|\WP_Error|null $user
     * @param string $username
     * @param string $password
     * @return \WP_User|\WP_Error|null
     */
    public static function authenticate($user, $username, $password)
    {
        self::$proven = 0;
        if (empty($_POST['draco_pk_login']) || empty($_POST['pk_id'])) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- checked next
            return $user;
        }
        $refuse = static fn (): \WP_Error => new \WP_Error('draco_passkey', __('The passkey could not be checked. Try again, or log in with your password.', 'draco-insomnis'));
        if (!wp_verify_nonce(sanitize_key(wp_unslash((string) $_POST['draco_pk_login'])), self::NONCE)) {
            return $refuse();
        }
        if (Mfa::blockedNow()) {
            return new \WP_Error('draco_locked', __('Too many attempts. Try again later.', 'draco-insomnis'));
        }
        $cid = self::cid();
        $challenge = $cid !== '' ? Passkeys::takeChallenge('login_' . $cid) : '';
        $got = Passkeys::posted(false);
        $uid = $got !== null ? Passkeys::userByHandle($got['pk_handle']) : 0;
        $pk = $uid > 0 && $got !== null ? Passkeys::find($uid, $got['pk_id']) : null;
        $account = $uid > 0 ? get_userdata($uid) : false;
        if ($challenge === '' || $got === null || $pk === null || !$account instanceof \WP_User) {
            return $refuse();
        }
        $r = Passkeys::webauthn(true)->assert($got['pk_client'], $got['pk_auth'], $got['pk_sig'], $challenge, (string) $pk['key'], (int) $pk['count']);
        if ($r['result'] !== 'ok') {
            CoSign::auditEndpoint('login:passkey_refused', $account, ['user_id' => $uid, 'reason' => $r['result'], 'passwordless' => true, 'timestamp' => time()]);

            return $refuse();
        }
        // A passkey proves who it is, but not that the account may log in now.
        if (!Mfa::appliesTo($account)) {
            return $refuse();
        }
        if (AccountLock::active() && AccountLock::refused($account)) {
            return new \WP_Error('draco_lock', __('This account can change the site, so it has to be approved by the site owner first. Log in with your password to ask for it.', 'draco-insomnis'));
        }
        // The co-signature runs after every other check. If its step is not there, nobody gets in without it.
        if (CoSign::active() && CoSign::requiredFor($account) && has_filter('authenticate', [CoSign::class, 'atAuthenticate']) === false) {
            return $refuse();
        }
        Passkeys::used($uid, (string) $pk['id'], $r['count'], $r['bs']);
        CoSign::auditEndpoint('login:passkey', $account, ['user_id' => $uid, 'passwordless' => true, 'timestamp' => time()]);
        self::$proven = $uid;

        return $account;
    }
}
