<?php

declare(strict_types=1);

namespace DracoInsomnis\Login;

defined('ABSPATH') || exit;

/**
 * «Ask for the second approval once every 7 days on each device» (docs/adr/0020): off by default.
 *
 * After a login that was really co-signed and finished, this browser keeps a random cookie whose hash is
 * stored on the account. Until it expires the co-signature is not asked for again here. It never stands in
 * for a login step: the passkey, or the password and the code, are asked every time (a trusted device does
 * not skip the code while the co-signature is remembered), so it does nothing with Two-step login off.
 *
 * It never renews itself: only a new co-signature starts another 7 days. It stops at once when the
 * password or the e-mail of the account changes, when whoever approved is no longer an (approved)
 * administrator, and, for every account, when the option or the co-signature is switched off.
 */
final class CoSignMemory
{
    public const OPTION = 'draco_cosign_remember';
    public const META = '_draco_cosign_devices';
    public const DAYS = 7;
    private const COOKIE = 'draco_cosign_dev_';
    private const MAX = 5;

    public static function enabled(): bool
    {
        return get_option(self::OPTION, 'no') === 'yes' && Mfa::active();
    }

    /** This browser was co-signed for this account in the last days, and nothing has changed since. */
    public static function valid(\WP_User $user): bool
    {
        if (!self::enabled() || !Mfa::appliesTo($user)) {
            return false;
        }
        $name = self::cookieName((int) $user->ID);
        $token = isset($_COOKIE[$name]) ? sanitize_key(wp_unslash((string) $_COOKIE[$name])) : '';
        if (preg_match('/^[a-f0-9]{64}$/', $token) !== 1) {
            return false;
        }
        $hash = self::hash($token);
        foreach (self::devices((int) $user->ID) as $row) {
            if (hash_equals($row['hash'], $hash)) {
                return $row['expires_at'] >= time() && hash_equals($row['account'], self::account($user)) && self::approverStands($user, $row['by']);
            }
        }

        return false;
    }

    /** Called once, when a co-signed login is complete. $by: the co-signer's account, 0 for a recovery e-mail. */
    public static function remember(\WP_User $user, int $by): void
    {
        if (!self::enabled() || !Mfa::appliesTo($user)) {
            return;
        }
        $token = bin2hex(random_bytes(32));
        $expires = time() + self::DAYS * DAY_IN_SECONDS;
        $list = array_values(array_filter(self::devices((int) $user->ID), static fn (array $r): bool => $r['expires_at'] >= time()));
        $list[] = ['hash' => self::hash($token), 'expires_at' => $expires, 'by' => $by, 'account' => self::account($user)];
        update_user_meta((int) $user->ID, self::META, array_slice($list, -self::MAX));
        $name = self::cookieName((int) $user->ID);
        if (!headers_sent()) {
            setcookie($name, $token, ['expires' => $expires, 'path' => COOKIEPATH ?: '/', 'domain' => COOKIE_DOMAIN ?: '', 'secure' => is_ssl(), 'httponly' => true, 'samesite' => 'Lax']);
        }
        $_COOKIE[$name] = $token;
    }

    /** Every account needs a new co-signature everywhere. */
    public static function forgetAll(): void
    {
        delete_metadata('user', 0, self::META, '', true);
    }

    private static function approverStands(\WP_User $user, int $by): bool
    {
        if ($by <= 0) {
            // Approved from a recovery mailbox (before ADR 0022): no longer a co-signature.
            return false;
        }
        $approver = get_userdata($by);

        return $approver instanceof \WP_User && user_can($approver, 'manage_options') && (!AccountLock::active() || AccountLock::approved($approver)) && CoSign::strongFactor($approver);
    }

    /** @return list<array{hash: string, expires_at: int, by: int, account: string}> */
    private static function devices(int $userId): array
    {
        $raw = get_user_meta($userId, self::META, true);
        $out = [];
        foreach (is_array($raw) ? $raw : [] as $row) {
            if (is_array($row) && !empty($row['hash']) && !empty($row['account'])) {
                $out[] = ['hash' => (string) $row['hash'], 'expires_at' => (int) ($row['expires_at'] ?? 0), 'by' => (int) ($row['by'] ?? 0), 'account' => (string) $row['account']];
            }
        }

        return $out;
    }

    /** One cookie per account: two administrators can share a computer. */
    private static function cookieName(int $userId): string
    {
        return self::COOKIE . substr(hash_hmac('sha256', 'cosign-cookie|' . $userId, wp_salt('secure_auth')), 0, 12);
    }

    private static function hash(string $token): string
    {
        return hash_hmac('sha256', 'cosign-device|' . $token, wp_salt('secure_auth'));
    }

    /** Changes with the password and with the e-mail, however they were changed. */
    private static function account(\WP_User $user): string
    {
        return hash_hmac('sha256', 'cosign-account|' . $user->ID . '|' . $user->user_pass . '|' . strtolower((string) $user->user_email), wp_salt('secure_auth'));
    }
}
