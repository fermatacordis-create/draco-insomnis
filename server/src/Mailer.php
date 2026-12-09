<?php

declare(strict_types=1);

namespace DracoInsomnis\Server;

use DracoInsomnis\Core\Smtp;

/**
 * The server edition's mail through a real mailbox (smtp_* in draco.ini). The password lives in its
 * own file next to draco.ini, readable by root only, so no site's PHP user can read it.
 *
 * A request runs as the site's PHP user, which cannot read that file: it leaves the message in its own
 * state folder (outbox/), and "draco mail flush" (root, every minute by its systemd timer) sends it.
 * Without smtp_host Draco keeps PHP's mail(), as before.
 */
final class Mailer
{
    public const PASSWORD_FILE = 'smtp-password';
    private const OUTBOX = 'outbox';
    /** A message that could not be sent for this long is dropped (and the reason kept). */
    public const GIVE_UP = 3 * 86400;
    private const STATUS = 'mail-status.json';

    /** @param array<string, string> $s */
    public static function configured(array $s): bool
    {
        return trim((string) ($s['smtp_host'] ?? '')) !== '';
    }

    public static function passwordFile(): string
    {
        return dirname(Config::file()) . '/' . self::PASSWORD_FILE;
    }

    /** Stores the password for root only (0600). */
    public static function savePassword(string $password): bool
    {
        $file = self::passwordFile();
        $old = umask(0077);
        $ok = @file_put_contents($file, $password) !== false;
        umask($old);

        return $ok && @chmod($file, 0600);
    }

    public static function password(): string
    {
        $file = self::passwordFile();

        return is_readable($file) ? rtrim((string) file_get_contents($file), "\r\n") : '';
    }

    /** The sender: smtp_from, else smtp_user when it is an address, else notify. @param array<string, string> $s */
    public static function from(array $s): string
    {
        foreach (['smtp_from', 'smtp_user', 'notify'] as $key) {
            // notify may list several addresses (the web set-up writes three): the first one.
            $value = (Config::list((string) ($s[$key] ?? '')) + [''])[0];
            if (filter_var($value, FILTER_VALIDATE_EMAIL) !== false) {
                return $value;
            }
        }

        return '';
    }

    /** @param array<string, string> $s */
    public static function client(array $s): Smtp
    {
        $secure = in_array($s['smtp_secure'] ?? '', [Smtp::SSL, Smtp::TLS, Smtp::NONE], true) ? (string) $s['smtp_secure'] : Smtp::TLS;
        $port = (int) ($s['smtp_port'] ?? 0);
        $port = $port > 0 && $port < 65536 ? $port : ($secure === Smtp::SSL ? 465 : 587);

        return new Smtp(trim((string) $s['smtp_host']), $port, $secure, trim((string) ($s['smtp_user'] ?? '')), self::password());
    }

    /**
     * Sends now (root: the command line). '' when the server accepted it, or why not.
     *
     * @param array<string, string> $s
     */
    public static function send(array $s, string $to, string $subject, string $body, string $replyTo = '', array $attachments = []): string
    {
        if (!self::configured($s)) {
            return 'no smtp_host in draco.ini';
        }
        $from = self::from($s);
        if ($from === '') {
            return 'no sender: set smtp_from (or notify) to an address of that mailbox';
        }
        if (trim((string) ($s['smtp_user'] ?? '')) !== '' && self::password() === '') {
            return 'no password: run "sudo draco mail password"';
        }

        return self::client($s)->send($from, 'Draco Insomnis', [$to], $subject, $body, $replyTo, $attachments);
    }

    /**
     * Without a mailbox: PHP's mail(), from the request itself. The message is built as for SMTP, so a
     * file goes as an attachment the same way. False when PHP has no mail() or it refused.
     *
     * @param list<array{name: string, type: string, data: string}> $attachments
     */
    public static function direct(string $to, string $subject, string $body, array $attachments = []): bool
    {
        if (!function_exists('mail') || filter_var($to, FILTER_VALIDATE_EMAIL) === false) {
            return false;
        }
        $from = 'draco@' . (preg_replace('/[^a-z0-9.-]/', '', strtolower(preg_replace('/:\d+$/', '', (string) ($_SERVER['HTTP_HOST'] ?? 'localhost')) ?? '')) ?: 'localhost');
        [$head, $text] = explode("\r\n\r\n", Smtp::message($from, 'Draco Insomnis', [$to], $subject, $body, '', null, $attachments), 2);
        // mail() writes To and Subject itself.
        $headers = array_values(array_filter(explode("\r\n", $head), static fn (string $h): bool => !preg_match('/^(To|Subject):/i', $h)));

        return @mail($to, Smtp::encodeHeader($subject), $text, implode("\r\n", $headers));
    }

    /**
     * A request (the site's PHP user) leaves the message for the root timer.
     *
     * @param list<array{name: string, type: string, data: string}> $attachments
     */
    public static function queue(string $userDir, string $to, string $subject, string $body, array $attachments = []): bool
    {
        $dir = rtrim($userDir, '/') . '/' . self::OUTBOX;
        if (!is_dir($dir) && !@mkdir($dir, 0700, true) && !is_dir($dir)) {
            return false;
        }
        $file = $dir . '/' . time() . '-' . bin2hex(random_bytes(4)) . '.json';
        $files = array_map(static fn (array $f): array => ['name' => (string) $f['name'], 'type' => (string) $f['type'], 'data' => base64_encode((string) $f['data'])], $attachments);
        $json = json_encode(['to' => $to, 'subject' => $subject, 'body' => $body, 'host' => (string) ($_SERVER['HTTP_HOST'] ?? ''), 'at' => time()] + ($files !== [] ? ['files' => $files] : []), JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        // Written aside and renamed, so the root timer never reads half a message.
        $tmp = $dir . '/.' . basename($file) . '.tmp';

        return is_string($json) && @file_put_contents($tmp, $json, LOCK_EX) !== false && @rename($tmp, $file);
    }

    /** Messages waiting, per PHP user folder. @return array<string, int> */
    public static function waiting(string $stateDir): array
    {
        $out = [];
        foreach (glob(rtrim($stateDir, '/') . '/u*/' . self::OUTBOX . '/*.json') ?: [] as $file) {
            $user = basename(dirname($file, 2));
            $out[$user] = ($out[$user] ?? 0) + 1;
        }

        return $out;
    }

    /**
     * Root: sends every message waiting in the PHP users' folders. Sent ones are removed; one that keeps
     * failing is dropped after three days. Returns [sent, failed, dropped].
     *
     * @return array{0: int, 1: int, 2: int}
     */
    public static function flush(string $stateDir, ?callable $sender = null, ?int $now = null): array
    {
        $now ??= time();
        [$sent, $failed, $dropped] = [0, 0, 0];
        $lastError = '';
        foreach (glob(rtrim($stateDir, '/') . '/u*/' . self::OUTBOX . '/*.json') ?: [] as $file) {
            $m = json_decode((string) @file_get_contents($file), true);
            if (!is_array($m) || !is_string($m['to'] ?? null) || !is_string($m['subject'] ?? null) || !is_string($m['body'] ?? null)) {
                @unlink($file);
                continue;
            }
            $settings = Config::forHost((string) ($m['host'] ?? ''));
            $files = [];
            foreach (is_array($m['files'] ?? null) ? $m['files'] : [] as $f) {
                if (is_array($f) && is_string($f['name'] ?? null) && is_string($f['data'] ?? null)) {
                    $files[] = ['name' => $f['name'], 'type' => (string) ($f['type'] ?? ''), 'data' => (string) base64_decode($f['data'], true)];
                }
            }
            $error = $sender !== null ? (string) $sender($settings, $m['to'], $m['subject'], $m['body'], $files) : self::send($settings, $m['to'], $m['subject'], $m['body'], '', $files);
            if ($error === '') {
                @unlink($file);
                $sent++;
                continue;
            }
            $lastError = $error;
            if ($now - (int) ($m['at'] ?? $now) > self::GIVE_UP) {
                @unlink($file);
                $dropped++;
            } else {
                $failed++;
            }
        }
        if ($sent + $failed + $dropped > 0) {
            self::writeStatus($stateDir, ['at' => $now, 'sent' => $sent, 'failed' => $failed, 'dropped' => $dropped, 'error' => $lastError]);
        }

        return [$sent, $failed, $dropped];
    }

    /** @param array<string, mixed> $status */
    public static function writeStatus(string $stateDir, array $status): void
    {
        @file_put_contents(rtrim($stateDir, '/') . '/' . self::STATUS, (string) json_encode($status, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES));
    }

    /** @return array<string, mixed> */
    public static function status(string $stateDir): array
    {
        $s = json_decode((string) @file_get_contents(rtrim($stateDir, '/') . '/' . self::STATUS), true);

        return is_array($s) ? $s : [];
    }
}
