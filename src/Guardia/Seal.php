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
    /** The fields of a row of the record of changes that are sealed (docs/adr/0024), in this order. */
    public const CHANGE_FIELDS = ['id', 'ran_at', 'finished_at', 'kind', 'op', 'target', 'detail', 'version_before', 'version_after', 'digest', 'files', 'user_id', 'user_login', 'via', 'confirmed_with', 'confirmation', 'state', 'file_sha'];

    /**
     * @param array<string, scalar|null> $row
     * @param list<string> $fields the sealed fields: an observation's, or those of another record (docs/adr/0024)
     */
    public static function next(string $previous, array $row, array $fields = self::FIELDS): string
    {
        $parts = [];
        foreach ($fields as $f) {
            $parts[] = (string) ($row[$f] ?? '');
        }

        return hash('sha256', $previous . "\n" . implode("\x1f", $parts));
    }

    /**
     * Walks the record in order.
     *
     * @param iterable<array<string, scalar|null>> $rows observations by id, each with «id» and «seal»; one with
     *     «emptied» lost its contents with a sealed note of it: its seal is only a link (docs/adr/0024)
     * @param string $head the last seal as stored apart; '' when nothing was sealed yet
     * @param list<string> $fields as in next()
     * @return array{sealed: int, unsealed: int, broken: int, last: string, head_ok: bool}
     *     broken: the id of the first row that does not match (0: none); unsealed: rows from before sealing
     */
    public static function verify(iterable $rows, string $head, array $fields = self::FIELDS): array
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
            if ($broken === 0 && empty($r['emptied']) && !hash_equals(self::next($prev, $r, $fields), $seal)) {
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
