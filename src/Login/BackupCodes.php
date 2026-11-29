<?php

declare(strict_types=1);

namespace DracoInsomnis\Login;

/**
 * Backup codes (docs/adr/0003): ten one-time codes for when the phone with the authenticator app is not
 * at hand. Shown once; kept only as HMAC-SHA256 with a key from the site's salts. Pure: the key is given.
 */
final class BackupCodes
{
    public const COUNT = 10;
    /** 31 characters that cannot be mistaken for each other (no 0/O, no 1/I/L): about 40 bits per code. */
    private const ALPHABET = '23456789ABCDEFGHJKMNPQRSTUVWXYZ';
    private const LENGTH = 8;

    /** @return list<string> «XXXX-XXXX» */
    public static function generate(int $count = self::COUNT): array
    {
        $out = [];
        while (count($out) < $count) {
            $c = '';
            for ($i = 0; $i < self::LENGTH; $i++) {
                $c .= self::ALPHABET[random_int(0, strlen(self::ALPHABET) - 1)];
            }
            $out[substr($c, 0, 4) . '-' . substr($c, 4)] = true;
        }

        return array_keys($out);
    }

    /** What a person typed, as stored: upper case, without spaces or dashes. */
    public static function normalise(string $typed): string
    {
        return strtoupper((string) preg_replace('/[\s-]/', '', $typed));
    }

    public static function looksLikeOne(string $typed): bool
    {
        $n = self::normalise($typed);

        return strlen($n) === self::LENGTH && strspn($n, self::ALPHABET) === self::LENGTH;
    }

    public static function hash(string $code, string $key): string
    {
        return hash_hmac('sha256', self::normalise($code), $key);
    }

    /**
     * @param list<string> $codes
     * @return list<string>
     */
    public static function hashAll(array $codes, string $key): array
    {
        return array_map(static fn (string $c): string => self::hash($c, $key), $codes);
    }

    /**
     * The position of the stored hash this code matches, or null. Every hash is compared in constant time.
     *
     * @param list<string> $hashes
     */
    public static function find(string $typed, array $hashes, string $key): ?int
    {
        if (!self::looksLikeOne($typed)) {
            return null;
        }
        $h = self::hash($typed, $key);
        $found = null;
        foreach (array_values($hashes) as $i => $stored) {
            if (hash_equals((string) $stored, $h) && $found === null) {
                $found = $i;
            }
        }

        return $found;
    }
}
