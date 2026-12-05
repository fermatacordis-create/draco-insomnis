<?php

declare(strict_types=1);

namespace DracoInsomnis\Core;

/**
 * A new administrator, for the editions without WordPress (PrestaShop, Joomla, Drupal, Moodle): the
 * administrators' ids are kept, and every check compares the list the CMS has now with the one kept.
 * An id that was not there is news. The first check only keeps the list. Removed ones are forgotten.
 *
 * The comparison runs when the CMS saves a user (who did it is then known) and also on a timer, so an
 * account written straight into the database (SQL injection, a stolen database password) is found too.
 * Plain PHP; the edition reads the list, keeps the string and sends the e-mail.
 */
final class AdminWatch
{
    /** E-mails a day at most; past that the event is still logged. */
    public const PER_DAY = 20;
    /** Seconds between timer checks in the editions that check on a request. */
    public const EVERY = 600;

    private const MARK = 'v1:';

    /** @param iterable<int|string> $ids */
    public static function encode(iterable $ids): string
    {
        $out = [];
        foreach ($ids as $id) {
            $id = (int) $id;
            if ($id > 0) {
                $out[$id] = $id;
            }
        }
        sort($out);

        return self::MARK . implode(',', $out);
    }

    /** @return list<int>|null null when nothing was kept yet */
    public static function decode(?string $kept): ?array
    {
        if ($kept === null || !str_starts_with($kept, self::MARK)) {
            return null;
        }
        $rest = substr($kept, strlen(self::MARK));
        if ($rest === '') {
            return [];
        }

        return array_values(array_filter(array_map('intval', explode(',', $rest)), static fn (int $id): bool => $id > 0));
    }

    /**
     * Ids in $now that $kept does not have. Nothing on the first check (nothing kept).
     *
     * @param iterable<int|string> $now
     * @return list<int>
     */
    public static function added(?string $kept, iterable $now): array
    {
        $known = self::decode($kept);
        if ($known === null) {
            return [];
        }
        $known = array_flip($known);
        $new = [];
        foreach ($now as $id) {
            $id = (int) $id;
            if ($id > 0 && !isset($known[$id])) {
                $new[$id] = $id;
            }
        }
        sort($new);

        return array_values($new);
    }

    /** Whether the string kept differs from the list now (so it must be written again). */
    public static function changed(?string $kept, iterable $now): bool
    {
        return $kept !== self::encode($now);
    }

    /**
     * Who made the change, as a key the edition translates:
     * 'user' (someone logged in, named), 'cli' (the server's command line), 'timer' (found by the
     * periodic check: not made through the site's own screens) or 'nobody'.
     */
    public static function by(string $actor, bool $cli, bool $timer): string
    {
        if ($timer) {
            return 'timer';
        }
        if ($actor !== '') {
            return 'user';
        }

        return $cli ? 'cli' : 'nobody';
    }

    /** Splits a long kept string for stores with short values (Joomla: 255). @return list<string> */
    public static function chunks(string $kept, int $size = 250): array
    {
        return $kept === '' ? [''] : str_split($kept, max(1, $size));
    }
}
