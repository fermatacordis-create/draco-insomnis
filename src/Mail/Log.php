<?php

declare(strict_types=1);

namespace DracoInsomnis\Mail;

defined('ABSPATH') || exit;

/** The last messages: when, to whom, subject and result. Never the body, where login codes travel. */
final class Log
{
    public const OPTION = 'draco_mail_log';
    private const KEEP = 50;
    /** @var array<string, int> Added to the next entry: which form submission the message confirms. */
    private static array $tag = [];

    /** @param array<string, int> $tag */
    public static function tag(array $tag): void
    {
        self::$tag = $tag;
    }

    /** @param string|array<int, string> $to */
    public static function add(string $transport, $to, string $subject, bool $ok, string $error): void
    {
        $rows = self::rows();
        array_unshift($rows, [
            'at' => time(),
            'transport' => $transport,
            'to' => implode(', ', array_map('strval', (array) $to)),
            'subject' => substr($subject, 0, 120),
            'ok' => $ok,
            'error' => $error,
        ] + self::$tag);
        update_option(self::OPTION, array_slice($rows, 0, self::KEEP), false);
    }

    /** @return list<array<string, mixed>> */
    public static function rows(): array
    {
        $rows = get_option(self::OPTION, []);

        return is_array($rows) ? array_values($rows) : [];
    }

    /** Empties the list. Message bodies were never stored. */
    public static function clear(): void
    {
        delete_option(self::OPTION);
    }
}
