<?php

declare(strict_types=1);

namespace DracoInsomnis\Server;

/**
 * The files of the web set-up (docs/adr/0014), all PHP that answers 404 and stops, so the web never
 * shows what they hold:
 *
 * - the ticket, wizardsetupdraco-<suffix>.php: what the owner uploads. It holds no code of the set-up,
 *   only an Ed25519 signature of Draco Insomnis; the set-up itself is part of Draco and runs from the
 *   guard, before that file could run.
 * - the key, draco-llave.php: 256 random bits, sent by e-mail in a zip.
 * - the fingerprint, .draco-huella.php: what the key must match. Deleting it starts afresh.
 */
final class WizardFiles
{
    /** The ticket's name: a random suffix of at least 16 letters and digits (82 bits). */
    public const TICKET = '/^wizardsetupdraco-[a-z0-9]{16,64}\.php$/';
    public const KEY = 'draco-llave.php';
    public const FINGERPRINT = '.draco-huella.php';
    /** Draco Insomnis's public key for the ticket (the private one never leaves the owner's machine). */
    public const PUBLIC_KEY = 'JNuRE5j40PjvTrHQ7jkrRkg4znQed11Guw6da+mTzxQ=';
    private const MAX_BYTES = 8192;

    /** Tests sign with their own key. */
    private static ?string $publicKey = null;

    public static function useKeyForTests(?string $base64): void
    {
        self::$publicKey = $base64;
    }

    public static function canVerify(): bool
    {
        return function_exists('sodium_crypto_sign_verify_detached');
    }

    /** The part that is signed: line ends as LF (an FTP upload in ASCII mode may change them). */
    private static function normal(string $content): string
    {
        return str_replace(["\r\n", "\r"], "\n", $content);
    }

    /** Whether a ticket's content carries a good signature. */
    public static function ticketValid(string $content): bool
    {
        if (!self::canVerify() || strlen($content) > self::MAX_BYTES) {
            return false;
        }
        $content = self::normal($content);
        if (!preg_match('/\A(.*\ndraco-wizard: 1\n.*)sig: ([A-Za-z0-9+\/]{86}==)\n\*\/\n?\z/s', $content, $m)) {
            return false;
        }
        $sig = base64_decode($m[2], true);
        $key = base64_decode(self::$publicKey ?? self::PUBLIC_KEY, true);
        if (!is_string($sig) || !is_string($key) || strlen($sig) !== SODIUM_CRYPTO_SIGN_BYTES || strlen($key) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
            return false;
        }

        return sodium_crypto_sign_verify_detached($sig, $m[1], $key);
    }

    /** The ticket's text, signed with a secret key (bin/sign-wizard.php, and the tests). */
    public static function ticket(string $secretKey, string $issued): string
    {
        $body = "<?php\n"
            . "// Draco Insomnis Server: configurador web / web set-up.\n"
            . "// Este archivo no hace nada por si mismo: subelo a la carpeta de tu web y abrelo en el navegador.\n"
            . "// This file does nothing by itself: upload it to your site's folder and open it in the browser.\n"
            . "http_response_code(404);\n"
            . "exit;\n"
            . "/*\n"
            . "draco-wizard: 1\n"
            . 'issued: ' . preg_replace('/[^0-9-]/', '', $issued) . "\n";

        return $body . 'sig: ' . base64_encode(sodium_crypto_sign_detached($body, $secretKey)) . "\n*/\n";
    }

    /** A new key: 256 random bits, URL-safe. */
    public static function newKey(): string
    {
        return rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
    }

    public static function keyFile(string $host, string $key): string
    {
        return "<?php\n"
            . "// Draco Insomnis: llave del configurador web de $host. Guardala: la necesitaras para volver a configurar Draco.\n"
            . "// Draco Insomnis: key of the web set-up of $host. Keep it: you need it to change Draco's settings again.\n"
            . "http_response_code(404);\n"
            . "exit;\n"
            . "/*\n"
            . "draco-key: 1\n"
            . "host: $host\n"
            . "key: $key\n"
            . "*/\n";
    }

    /** The key in a key file, or '' when it is not one. */
    public static function keyIn(string $content): string
    {
        if (strlen($content) > self::MAX_BYTES) {
            return '';
        }

        return preg_match('/^draco-key: 1\n(?:.*\n)*?key: ([A-Za-z0-9_-]{43})$/m', self::normal($content), $m) === 1 ? $m[1] : '';
    }

    /**
     * What is kept of the key: Argon2id where PHP has it, else HMAC-SHA256 with the site's secret.
     * The key has 256 random bits, so neither can be reversed; Argon2id also costs time to try.
     */
    public static function hash(string $key, string $secret): string
    {
        if (defined('PASSWORD_ARGON2ID')) {
            return password_hash($key, PASSWORD_ARGON2ID);
        }

        return 'hmac-sha256:' . hash_hmac('sha256', $key, $secret);
    }

    public static function matches(string $key, string $hash, string $secret): bool
    {
        if ($key === '' || $hash === '') {
            return false;
        }
        if (str_starts_with($hash, 'hmac-sha256:')) {
            return hash_equals($hash, 'hmac-sha256:' . hash_hmac('sha256', $key, $secret));
        }

        return str_starts_with($hash, '$argon2id$') && password_verify($key, $hash);
    }

    public static function fingerprintFile(string $host, string $hash): string
    {
        return "<?php\n"
            . "// Draco Insomnis: huella de la llave del configurador web. Si pierdes la llave, borra este archivo y empieza de cero.\n"
            . "// Draco Insomnis: fingerprint of the web set-up key. If you lose the key, delete this file and start afresh.\n"
            . "http_response_code(404);\n"
            . "exit;\n"
            . "/*\n"
            . "draco-fingerprint: 1\n"
            . "host: $host\n"
            . "hash: $hash\n"
            . "*/\n";
    }

    /** The hash in a fingerprint file, or ''. */
    public static function hashIn(string $content): string
    {
        if (strlen($content) > self::MAX_BYTES) {
            return '';
        }

        return preg_match('/^draco-fingerprint: 1\n(?:.*\n)*?hash: (\S{20,200})$/m', self::normal($content), $m) === 1 ? $m[1] : '';
    }

    /** A file read only when it is a plain file (not a link) of a sane size. */
    public static function read(string $path): ?string
    {
        if (!is_file($path) || is_link($path) || (int) @filesize($path) > self::MAX_BYTES) {
            return null;
        }
        $c = @file_get_contents($path);

        return is_string($c) ? $c : null;
    }

    /**
     * A zip with one file, stored without compression: no ZipArchive needed, and any system opens it.
     * Without a password on purpose: mail services refuse zips they cannot look into.
     */
    public static function zip(string $name, string $data, int $now): string
    {
        $t = getdate($now);
        $time = ($t['hours'] << 11) | ($t['minutes'] << 5) | intdiv($t['seconds'], 2);
        $date = ((max(1980, $t['year']) - 1980) << 9) | ($t['mon'] << 5) | $t['mday'];
        $crc = crc32($data);
        $size = strlen($data);
        $common = pack('vvvvvVVVvv', 20, 0, 0, $time, $date, $crc, $size, $size, strlen($name), 0);
        $local = "PK\x03\x04" . $common . $name . $data;
        // Made by Unix (3) so the 0644 permissions in the external attributes count.
        $central = "PK\x01\x02" . pack('v', 0x0314) . $common . pack('vvvVV', 0, 0, 0, 0x81A40000, 0) . $name;

        return $local . $central . "PK\x05\x06" . pack('vvvvVVv', 0, 0, 1, 1, strlen($central), strlen($local), 0);
    }
}
