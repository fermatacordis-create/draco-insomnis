<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

/**
 * Guardia's sealed record (docs/adr/0004), without WordPress: every observation carries the SHA-256 of
 * the one before it and of its own fields, so editing or deleting a row breaks the chain from there on.
 *
 * The chain only proves something together with a copy of the last seal kept elsewhere (Draco's log,
 * the alert e-mails): someone who rewrites every row and the stored last seal is caught by those.
 */
final class Seal
{
    /** The fields of an observation that are sealed, in this order. */
    public const FIELDS = ['item_id', 'event', 'severity', 'back_count', 'observed_at', 'details'];

    /** @param array<string, scalar|null> $row */
    public static function next(string $previous, array $row): string
    {
        $parts = [];
        foreach (self::FIELDS as $f) {
            $parts[] = (string) ($row[$f] ?? '');
        }

        return hash('sha256', $previous . "\n" . implode("\x1f", $parts));
    }

    /**
     * Walks the record in order.
     *
     * @param iterable<array<string, scalar|null>> $rows observations by id, each with «id» and «seal»
     * @param string $head the last seal as stored apart; '' when nothing was sealed yet
     * @return array{sealed: int, unsealed: int, broken: int, last: string, head_ok: bool}
     *     broken: the id of the first row that does not match (0: none); unsealed: rows from before sealing
     */
    public static function verify(iterable $rows, string $head): array
    {
        $prev = '';
        $sealed = 0;
        $unsealed = 0;
        $broken = 0;
        foreach ($rows as $r) {
            $seal = (string) ($r['seal'] ?? '');
            if ($seal === '') {
                // Rows from before this version come first; a row without a seal after a sealed one was blanked.
                if ($sealed > 0 && $broken === 0) {
                    $broken = (int) $r['id'];
                }
                $unsealed++;
                continue;
            }
            if ($broken === 0 && !hash_equals(self::next($prev, $r), $seal)) {
                $broken = (int) $r['id'];
            }
            $prev = $seal;
            $sealed++;
        }

        return ['sealed' => $sealed, 'unsealed' => $unsealed, 'broken' => $broken, 'last' => $prev, 'head_ok' => hash_equals($head, $prev)];
    }

    /** The first characters of a seal, as the screen and the e-mails show it. */
    public static function short(string $seal): string
    {
        return substr($seal, 0, 16);
    }
}
