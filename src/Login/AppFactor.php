<?php

declare(strict_types=1);

namespace DracoInsomnis\Login;

use DracoInsomnis\Mail\Crypto;
use DracoInsomnis\Mail\Template;
use DracoInsomnis\Shield\Store;

defined('ABSPATH') || exit;

/**
 * Where a person's login app and backup codes live (docs/adr/0003). The secret is kept encrypted with
 * the SMTP password's AES-256-GCM helper, bound to the user; backup codes only as keyed hashes. If the
 * site's salts change the secret can no longer be read: the app then counts as off and the e-mail code
 * takes over, until the person sets the app up again.
 */
final class AppFactor
{
    public const META_SECRET = '_draco_app_secret';
    public const META_PENDING = '_draco_app_pending';
    public const META_LAST = '_draco_app_last';
    public const META_CODES = '_draco_app_codes';
    public const META_SINCE = '_draco_app_since';
    /** Set-up must be finished within this time. */
    public const PENDING_TTL = 900;
    /** Wrong codes allowed on the Login app screen in PENDING_TTL. */
    public const MAX_TRIES = 5;
    /** The backup codes just made, shown once on the next screen. */
    private const SHOW = 'draco_app_show_';
    private const TRIES = 'draco_app_try_';
    private const FAILS = 'draco_app_fail_';
    private const STEP_USED = 'draco_app_step_';
    private const CODE_USED = 'draco_app_bk_';

    public static function available(): bool
    {
        return function_exists('openssl_encrypt') && function_exists('openssl_decrypt');
    }

    private static function aad(int $userId): string
    {
        return 'draco-login-app|' . $userId;
    }

    private static function codesKey(): string
    {
        return hash_hmac('sha256', 'draco-insomnis|backup-codes', wp_salt('secure_auth'));
    }

    /** The person's secret in Base32, or '' when the app is off (or its secret can no longer be read). */
    public static function secret(int $userId): string
    {
        $stored = (string) get_user_meta($userId, self::META_SECRET, true);

        return $stored === '' ? '' : Crypto::decrypt($stored, self::aad($userId));
    }

    public static function enabled(int $userId): bool
    {
        return $userId > 0 && self::secret($userId) !== '';
    }

    /** Switched on once, but its secret no longer opens (the site's salts changed). */
    public static function unreadable(int $userId): bool
    {
        return (string) get_user_meta($userId, self::META_SECRET, true) !== '' && self::secret($userId) === '';
    }

    public static function since(int $userId): int
    {
        return (int) get_user_meta($userId, self::META_SINCE, true);
    }

    /** Starts the set-up: a new secret, waiting for a code from the app. */
    public static function begin(int $userId): string
    {
        $secret = Totp::newSecret();
        update_user_meta($userId, self::META_PENDING, ['secret' => Crypto::encrypt($secret, self::aad($userId)), 'at' => time()]);

        return $secret;
    }

    /** The secret of the set-up under way, or '' when there is none (or it expired). */
    public static function pendingSecret(int $userId): string
    {
        $pending = get_user_meta($userId, self::META_PENDING, true);
        if (!is_array($pending) || time() - (int) ($pending['at'] ?? 0) > self::PENDING_TTL) {
            return '';
        }

        return Crypto::decrypt((string) ($pending['secret'] ?? ''), self::aad($userId));
    }

    public static function cancel(int $userId): void
    {
        delete_user_meta($userId, self::META_PENDING);
    }

    /** True while there are tries left on the screen; each call counts one. */
    public static function tryLeft(int $userId): bool
    {
        return Store::bump(self::TRIES . $userId, self::PENDING_TTL) <= self::MAX_TRIES;
    }

    /**
     * Finishes the set-up with a code from the app: 'on' (and $codes gets the backup codes), 'bad',
     * 'expired' or 'limit'.
     *
     * @param list<string> $codes
     */
    public static function confirm(int $userId, string $code, array &$codes, ?int $now = null): string
    {
        $secret = self::pendingSecret($userId);
        if ($secret === '') {
            self::cancel($userId);

            return 'expired';
        }
        if (!self::tryLeft($userId)) {
            self::cancel($userId);

            return 'limit';
        }
        $step = Totp::verify((string) Totp::base32Decode($secret), $code, $now ?? time());
        if ($step === null) {
            return 'bad';
        }
        $stored = Crypto::encrypt($secret, self::aad($userId));
        if ($stored === '') {
            return 'expired';
        }
        update_user_meta($userId, self::META_SECRET, $stored);
        update_user_meta($userId, self::META_LAST, $step);
        update_user_meta($userId, self::META_SINCE, time());
        self::cancel($userId);
        $codes = self::newCodes($userId);

        return 'on';
    }

    /**
     * Wrong app or backup codes at login, per person and whatever the login attempt: past MAX_TRIES in
     * PENDING_TTL the app path closes and the e-mail code is the only way on.
     */
    public static function loginBlocked(int $userId): bool
    {
        return (int) get_transient(self::FAILS . $userId) >= self::MAX_TRIES;
    }

    public static function loginFailed(int $userId): void
    {
        set_transient(self::FAILS . $userId, (int) get_transient(self::FAILS . $userId) + 1, self::PENDING_TTL);
    }

    /** A code from the app, for now. Each step works once, even for two requests at the same moment. */
    public static function checkApp(int $userId, string $code, ?int $now = null): bool
    {
        $secret = self::secret($userId);
        if ($secret === '') {
            return false;
        }
        $last = (int) get_user_meta($userId, self::META_LAST, true);
        $step = Totp::verify((string) Totp::base32Decode($secret), $code, $now ?? time(), $last);
        if ($step === null || Store::bump(self::STEP_USED . $userId . '_' . $step, 3 * Totp::PERIOD) > 1) {
            return false;
        }
        update_user_meta($userId, self::META_LAST, $step);

        return true;
    }

    /** A backup code: right, unused, and now spent. */
    public static function useBackup(int $userId, string $typed): bool
    {
        $hashes = self::hashes($userId);
        $i = BackupCodes::find($typed, $hashes, self::codesKey());
        if ($i === null || Store::bump(self::CODE_USED . substr($hashes[$i], 0, 24), DAY_IN_SECONDS) > 1) {
            return false;
        }
        array_splice($hashes, $i, 1);
        update_user_meta($userId, self::META_CODES, $hashes);

        return true;
    }

    /** What the person typed, as an app code or a backup code: 'app', 'backup' or ''. */
    public static function check(int $userId, string $typed): string
    {
        $digits = (string) preg_replace('/\s/', '', $typed);
        if (preg_match('/^\d{' . Totp::DIGITS . '}$/', $digits) === 1) {
            return self::checkApp($userId, $digits) ? 'app' : '';
        }

        return self::useBackup($userId, $typed) ? 'backup' : '';
    }

    /** @return list<string> */
    private static function hashes(int $userId): array
    {
        $raw = get_user_meta($userId, self::META_CODES, true);

        return is_array($raw) ? array_values(array_map('strval', $raw)) : [];
    }

    public static function remaining(int $userId): int
    {
        return count(self::hashes($userId));
    }

    /**
     * New backup codes; every old one stops working.
     *
     * @return list<string>
     */
    public static function newCodes(int $userId): array
    {
        $codes = BackupCodes::generate();
        update_user_meta($userId, self::META_CODES, BackupCodes::hashAll($codes, self::codesKey()));
        set_transient(self::SHOW . $userId, Crypto::encrypt(implode(',', $codes), self::aad($userId) . '|show'), 10 * MINUTE_IN_SECONDS);

        return $codes;
    }

    /**
     * The codes just made, once: reading them forgets them.
     *
     * @return list<string>
     */
    public static function takeShown(int $userId): array
    {
        $stored = get_transient(self::SHOW . $userId);
        delete_transient(self::SHOW . $userId);
        $plain = is_string($stored) ? Crypto::decrypt($stored, self::aad($userId) . '|show') : '';

        return $plain === '' ? [] : explode(',', $plain);
    }

    public static function disable(int $userId): void
    {
        foreach ([self::META_SECRET, self::META_PENDING, self::META_LAST, self::META_CODES, self::META_SINCE] as $meta) {
            delete_user_meta($userId, $meta);
        }
        delete_transient(self::SHOW . $userId);
    }

    /** A notice to the person's own mailbox and the log. */
    public static function tell(\WP_User $user, string $event, string $what, array $fields = []): void
    {
        CoSign::auditEndpoint('login:' . $event, $user, $fields + ['user_id' => (int) $user->ID, 'timestamp' => time()]);
        $site = wp_specialchars_decode((string) get_bloginfo('name'), ENT_QUOTES);
        $title = __('Security notice', 'draco-insomnis');
        $tail = __('If this was not you, log in, change your password and set the login app up again.', 'draco-insomnis');
        Template::send((string) $user->user_email, sprintf('[%s] %s', $site, $title), $what . "\n\n" . $tail, $title, [$what, $tail], ['tone' => 'orange']);
    }
}
