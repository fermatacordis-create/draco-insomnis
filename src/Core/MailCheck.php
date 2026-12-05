<?php
declare(strict_types=1);

namespace DracoInsomnis\Core;

/**
 * For the CMSs that send with their own mailer (PrestaShop, Joomla, Moodle): how the site sends, whether
 * that is likely to reach an inbox, and the short log of what Draco itself sent through it.
 * No transport here: the CMS keeps its own SMTP settings, Draco only says what it sees.
 */
final class MailCheck
{
    /** The CMS sends through a mail server with encryption. */
    public const SMTP = 'smtp';
    /** Through a mail server, but the password would travel without encryption. */
    public const SMTP_PLAIN = 'smtp_plain';
    /** PHP's mail() or the server's sendmail: often spam, or it never leaves the server. */
    public const LOCAL = 'local';
    /** The CMS is set never to send mail. */
    public const OFF = 'off';
    public const LOG_SIZE = 20;

    /**
     * What the CMS's mail setting means.
     *
     * @param string $method 'smtp', 'mail', 'sendmail', 'off' (as each CMS names it, mapped by the caller)
     * @param string $secure 'ssl', 'tls' or '' / 'none'
     */
    public static function verdict(string $method, string $host = '', string $secure = '', bool $withPassword = true): string
    {
        $method = strtolower(trim($method));
        if ($method === 'off') {
            return self::OFF;
        }
        if ($method !== 'smtp' || trim($host) === '') {
            return self::LOCAL;
        }
        $encrypted = in_array(strtolower(trim($secure)), ['ssl', 'tls', 'starttls'], true);
        if ($withPassword && !$encrypted && !Smtp::mayAuthenticate(trim($host), false)) {
            return self::SMTP_PLAIN;
        }

        return self::SMTP;
    }

    /**
     * Moodle's smtphosts: "host:port" lines or ';'-separated; the first one counts.
     *
     * @return string the host, or ''
     */
    public static function firstHost(string $hosts): string
    {
        $first = trim((string) preg_split('/[;\n]/', $hosts)[0]);

        return trim((string) preg_replace('/:\d+$/', '', $first));
    }

    /**
     * Adds one row on top of the log and keeps the last LOG_SIZE.
     *
     * @param list<array{at: int, kind: string, to: string, subject: string, error: string}> $log
     * @return list<array{at: int, kind: string, to: string, subject: string, error: string}>
     */
    public static function push(array $log, string $kind, string $to, string $subject, string $error, int $now): array
    {
        array_unshift($log, [
            'at' => $now,
            'kind' => mb_substr($kind, 0, 20),
            'to' => mb_substr($to, 0, 190),
            'subject' => mb_substr($subject, 0, 190),
            'error' => mb_substr($error, 0, 240),
        ]);

        return array_slice(array_values($log), 0, self::LOG_SIZE);
    }

    /** @return list<array{at: int, kind: string, to: string, subject: string, error: string}> */
    public static function decode(string $json): array
    {
        $rows = json_decode($json, true);
        if (!is_array($rows)) {
            return [];
        }
        $out = [];
        foreach ($rows as $r) {
            if (is_array($r) && isset($r['at'], $r['to'], $r['subject'])) {
                $out[] = ['at' => (int) $r['at'], 'kind' => (string) ($r['kind'] ?? ''), 'to' => (string) $r['to'], 'subject' => (string) $r['subject'], 'error' => (string) ($r['error'] ?? '')];
            }
        }

        return array_slice($out, 0, self::LOG_SIZE);
    }

    public static function encode(array $log): string
    {
        return (string) json_encode(array_values($log), JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    }
}
