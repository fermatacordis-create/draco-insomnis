<?php

declare(strict_types=1);

namespace DracoInsomnis\Login;

/**
 * Authenticator-app codes (docs/adr/0003): RFC 6238 TOTP as every app expects it — HMAC-SHA1, 6 digits,
 * 30-second steps, 160-bit secrets in Base32. Pure: no WordPress, no clock of its own.
 */
final class Totp
{
    public const DIGITS = 6;
    public const PERIOD = 30;
    /** Steps accepted either side of now, for clocks that drift. */
    public const WINDOW = 1;
    public const SECRET_BYTES = 20;

    private const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

    /** A new secret, in Base32. */
    public static function newSecret(): string
    {
        return self::base32Encode(random_bytes(self::SECRET_BYTES));
    }

    public static function base32Encode(string $bin): string
    {
        $bits = '';
        foreach (str_split($bin) as $c) {
            $bits .= str_pad(decbin(ord($c)), 8, '0', STR_PAD_LEFT);
        }
        $out = '';
        foreach (str_split($bits, 5) as $chunk) {
            $out .= self::ALPHABET[bindec(str_pad($chunk, 5, '0'))];
        }

        return $bin === '' ? '' : $out;
    }

    /** The bytes of a Base32 secret (spaces, dashes, padding and case ignored), or null if it is not Base32. */
    public static function base32Decode(string $b32): ?string
    {
        $b32 = strtoupper((string) preg_replace('/[\s=-]/', '', $b32));
        if ($b32 === '' || strspn($b32, self::ALPHABET) !== strlen($b32)) {
            return null;
        }
        $bits = '';
        foreach (str_split($b32) as $c) {
            $bits .= str_pad(decbin((int) strpos(self::ALPHABET, $c)), 5, '0', STR_PAD_LEFT);
        }
        $out = '';
        foreach (str_split($bits, 8) as $byte) {
            if (strlen($byte) === 8) {
                $out .= chr((int) bindec($byte));
            }
        }

        return $out;
    }

    /** RFC 4226 HOTP. */
    public static function hotp(string $key, int $counter, int $digits = self::DIGITS): string
    {
        $mac = hash_hmac('sha1', pack('J', $counter), $key, true);
        $offset = ord($mac[19]) & 0x0f;
        $bin = ((ord($mac[$offset]) & 0x7f) << 24) | (ord($mac[$offset + 1]) << 16) | (ord($mac[$offset + 2]) << 8) | ord($mac[$offset + 3]);

        return str_pad((string) ($bin % (10 ** $digits)), $digits, '0', STR_PAD_LEFT);
    }

    public static function step(int $time): int
    {
        return intdiv($time, self::PERIOD);
    }

    public static function code(string $key, int $time, int $digits = self::DIGITS): string
    {
        return self::hotp($key, self::step($time), $digits);
    }

    /**
     * The step a code belongs to, if it is right for now (± WINDOW) and newer than $lastStep; null otherwise.
     * Every candidate step is compared, in constant time, so the answer takes as long whatever the code.
     */
    public static function verify(string $key, string $code, int $time, int $lastStep = 0): ?int
    {
        if ($key === '' || preg_match('/^\d{' . self::DIGITS . '}$/', $code) !== 1) {
            return null;
        }
        $now = self::step($time);
        $found = null;
        for ($s = $now - self::WINDOW; $s <= $now + self::WINDOW; $s++) {
            if (hash_equals(self::hotp($key, $s), $code) && $s > $lastStep && $found === null) {
                $found = $s;
            }
        }

        return $found;
    }

    /** The otpauth:// address apps read from the QR code. */
    public static function uri(string $issuer, string $account, string $secret): string
    {
        $label = rawurlencode($issuer) . ':' . rawurlencode($account);

        return 'otpauth://totp/' . $label . '?' . http_build_query([
            'secret' => $secret,
            'issuer' => $issuer,
            'algorithm' => 'SHA1',
            'digits' => self::DIGITS,
            'period' => self::PERIOD,
        ], '', '&', PHP_QUERY_RFC3986);
    }

    /** The secret in groups of four, easier to type by hand. */
    public static function grouped(string $secret): string
    {
        return trim(chunk_split($secret, 4, ' '));
    }
}
