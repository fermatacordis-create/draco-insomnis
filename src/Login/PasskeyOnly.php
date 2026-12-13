<?php

declare(strict_types=1);

namespace DracoInsomnis\Login;

/**
 * «Log in only with my passkey» (docs/adr/0009, 13-dic-2026): a person who has a passkey can choose that
 * their account opens only with it. The password is still the first step of the password login, but the
 * second step is then only the passkey: no code by e-mail, no login app, no backup code, no trusted
 * device. A stolen password, even with the mailbox, is not enough. «Log in with a passkey» works as before,
 * and so does the confirmation before changing code, with the passkey only.
 *
 * It is the person's choice, never imposed, and only once they have a passkey. Without passkeys it is off
 * by itself (an administrator removing them for a lost phone switches it off). The way back for someone who
 * lost every device: an administrator removes their passkeys; for an administrator, also the recovery file
 * (docs/adr/0018). A site can refuse it with the filter draco_insomnis_passkey_only_allowed.
 */
final class PasskeyOnly
{
    public const META = '_draco_passkey_only';

    public static function allowed(): bool
    {
        /**
         * Whether people may choose to log in only with their passkey.
         *
         * @param bool $allowed true by default
         */
        return (bool) apply_filters('draco_insomnis_passkey_only_allowed', true);
    }

    /** This account opens only with a passkey now. */
    public static function on(int $userId): bool
    {
        return $userId > 0 && get_user_meta($userId, self::META, true) === 'yes' && self::allowed() && Passkeys::available() && Passkeys::has($userId);
    }

    /** The person may switch it on: they have a passkey and the site allows it. */
    public static function canChoose(int $userId): bool
    {
        return self::allowed() && Passkeys::available() && Passkeys::has($userId);
    }

    public static function set(int $userId, bool $on): void
    {
        if ($on) {
            update_user_meta($userId, self::META, 'yes');
        } else {
            delete_user_meta($userId, self::META);
        }
    }
}
