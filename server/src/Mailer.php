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
            $value = trim((string) ($s[$key] ?? ''));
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
    public static function send(array $s, string $to, string $subject, string $body, string $replyTo = ''): string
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

        return self::client($s)->send($from, 'Draco Insomnis', [$to], $subject, $body, $replyTo);
    }

    /** A request (the site's PHP user) leaves the message for the root timer. */
    public static function queue(string $userDir, string $to, string $subject, string $body): bool
    {
        $dir = rtrim($userDir, '/') . '/' . self::OUTBOX;
        if (!is_dir($dir) && !@mkdir($dir, 0700, true) && !is_dir($dir)) {
            return false;
        }
        $file = $dir . '/' . time() . '-' . bin2hex(random_bytes(4)) . '.json';
        $json = json_encode(['to' => $to, 'subject' => $subject, 'body' => $body, 'host' => (string) ($_SERVER['HTTP_HOST'] ?? ''), 'at' => time()], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);

        return is_string($json) && @file_put_contents($file, $json, LOCK_EX) !== false;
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
            $error = $sender !== null ? (string) $sender($settings, $m['to'], $m['subject'], $m['body']) : self::send($settings, $m['to'], $m['subject'], $m['body']);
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
