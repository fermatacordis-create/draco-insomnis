<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

defined('ABSPATH') || exit;

/**
 * The e-mail code Guardia asks for before what cannot be undone or acts by itself (docs/adr/0002):
 * deleting a quarantined file for good, and switching automatic block on. Only when Draco's login MFA
 * applies to that administrator; one code per administrator and purpose, 15 minutes, 5 tries.
 */
final class Confirm
{
    private const KEY = 'draco_guardia_code_';
    private const TTL = 900;
    private const TRIES = 5;

    public const SENT = 'code_sent';
    public const WRONG = 'code_wrong';
    public const EXPIRED = 'code_expired';
    public const OK = 'ok';
    public const NOT_SENT = 'code_not_sent';

    public static function needed(\WP_User $user): bool
    {
        return \DracoInsomnis\Login\Mfa::active() && \DracoInsomnis\Login\Mfa::requiredFor($user);
    }

    /** Sends a code for $purpose about $subject (an entry name, or '' for a setting). */
    public static function send(\WP_User $user, string $purpose, string $subject = ''): string
    {
        $code = \DracoInsomnis\Login\Challenge::newCode();
        set_transient(self::KEY . $purpose . '_' . $user->ID, ['subject' => $subject, 'hash' => \DracoInsomnis\Login\Challenge::hash($code), 'tries' => 0], self::TTL);

        return \DracoInsomnis\Login\Mfa::send($user, $code, (string) $user->user_email, $purpose) ? self::SENT : self::NOT_SENT;
    }

    /** Checks a code; the code is gone once right, or after too many tries. */
    public static function check(\WP_User $user, string $purpose, string $subject, string $code): string
    {
        $key = self::KEY . $purpose . '_' . $user->ID;
        $row = get_transient($key);
        if (!is_array($row) || ($row['subject'] ?? '') !== $subject) {
            return self::EXPIRED;
        }
        $row['tries'] = (int) $row['tries'] + 1;
        if ($row['tries'] > self::TRIES) {
            delete_transient($key);

            return self::EXPIRED;
        }
        set_transient($key, $row, self::TTL);
        if (preg_match('/^\d{6}$/', $code) !== 1 || !hash_equals((string) $row['hash'], \DracoInsomnis\Login\Challenge::hash($code))) {
            return self::WRONG;
        }
        delete_transient($key);

        return self::OK;
    }
}
