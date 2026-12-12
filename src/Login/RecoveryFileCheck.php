<?php

declare(strict_types=1);

namespace DracoInsomnis\Login;

/**
 * The recovery file of docs/adr/0018, without WordPress: its name, its content and the checks on the file
 * someone uploaded. The file is a ticket: if the web server ever runs it, it answers 404 and shows nothing.
 *
 * The same ticket, with its own name and tag, unlocks Draco's settings in strict mode (docs/adr/0019):
 * $kind 'recovery' (the default) or 'unlock'. A ticket of one kind never passes for the other.
 */
final class RecoveryFileCheck
{
    /** Minutes to upload the file, counted from the request (owner's decision 4). */
    public const TTL = 900;
    public const MAX_BYTES = 1024;
    /** Clock difference tolerated between PHP and the file system, in seconds. */
    public const SKEW = 5;
    /** kind => the tag in its name and in its line. */
    private const TAGS = ['recovery' => 'draco-recovery', 'unlock' => 'draco-unlock'];
    private const ALPHABET = 'abcdefghijklmnopqrstuvwxyz0123456789';

    /** 20 lower-case letters and digits, about 103 bits. */
    public static function newId(): string
    {
        $id = '';
        for ($i = 0; $i < 20; $i++) {
            $id .= self::ALPHABET[random_int(0, 35)];
        }

        return $id;
    }

    /** 256 random bits, in hex. */
    public static function newCode(): string
    {
        return bin2hex(random_bytes(32));
    }

    public static function validId(string $id): bool
    {
        return preg_match('/^[a-z0-9]{20}$/', $id) === 1;
    }

    private static function tag(string $kind): string
    {
        return self::TAGS[$kind] ?? self::TAGS['recovery'];
    }

    public static function fileName(string $id, string $kind = 'recovery'): string
    {
        return self::tag($kind) . '-' . $id . '.php';
    }

    public static function content(string $code, string $kind = 'recovery'): string
    {
        return '<?php http_response_code(404); exit; // ' . self::tag($kind) . ' v1 ' . $code . "\n";
    }

    /**
     * Looks at the uploaded file. Returns [result, code]: result is 'ok' (the code is the one inside),
     * 'missing', 'not_plain' (a link, a folder…), 'too_big', 'old' (there before the request), 'late'
     * (uploaded after the time ran out) or 'bad_content'.
     *
     * @return array{0: string, 1: string}
     */
    public static function read(string $folder, string $id, int $requestedAt, int $now, string $kind = 'recovery'): array
    {
        if (!self::validId($id)) {
            return ['missing', ''];
        }
        $path = rtrim($folder, '/\\') . '/' . self::fileName($id, $kind);
        clearstatcache(true, $path);
        if (is_link($path)) {
            return ['not_plain', ''];
        }
        if (!file_exists($path)) {
            return ['missing', ''];
        }
        if (!is_file($path)) {
            return ['not_plain', ''];
        }
        $size = filesize($path);
        if ($size === false || $size > self::MAX_BYTES) {
            return ['too_big', ''];
        }
        // ctime is when the file arrived: FTP clients and file managers cannot set it back.
        $ctime = filectime($path);
        if ($ctime === false || $ctime < $requestedAt - self::SKEW) {
            return ['old', ''];
        }
        if ($ctime > $requestedAt + self::TTL + self::SKEW || $now > $requestedAt + self::TTL) {
            return ['late', ''];
        }
        $text = file_get_contents($path);
        if (!is_string($text)) {
            return ['missing', ''];
        }

        return ($code = self::codeIn($text, $kind)) !== '' ? ['ok', $code] : ['bad_content', ''];
    }

    /** The code in the text of a recovery file, or '' if the text is not exactly one. CRLF is accepted (FTP in ASCII mode). */
    public static function codeIn(string $text, string $kind = 'recovery'): string
    {
        $text = ltrim($text, "\u{FEFF}");
        $text = rtrim($text, "\r\n \t");

        return preg_match('/^<\?php http_response_code\(404\); exit; \/\/ ' . preg_quote(self::tag($kind), '/') . ' v1 ([a-f0-9]{64})$/D', $text, $m) === 1 ? $m[1] : '';
    }

    /** Deletes the file; false when the host does not let PHP delete it. */
    public static function remove(string $folder, string $id, string $kind = 'recovery'): bool
    {
        if (!self::validId($id)) {
            return false;
        }
        $path = rtrim($folder, '/\\') . '/' . self::fileName($id, $kind);
        if (is_link($path) || !is_file($path)) {
            return !file_exists($path) && !is_link($path);
        }

        return @unlink($path); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.unlink_unlink -- a host that refuses is told to the person
    }
}
