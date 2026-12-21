<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

defined('ABSPATH') || exit;

/**
 * The origin of each change, on this site (docs/adr/0024, step 2): what Origin decides, with the recorded
 * operations and what is on the disk, and how the screen and the e-mail say it.
 *
 * The origin is written in Vigía's sealed record as one more entry about the finding, never by changing
 * it: «Changed without confirmation» stays in the history after somebody answers for it.
 */
final class Origins
{
    /** kind => when the last scan that could read it began. A kind missing here has only «before». */
    public const OPTION_SEEN = 'draco_guardia_origins';
    /** Changes whose operation was not complete, for the next scan. */
    public const OPTION_CHECKING = 'draco_guardia_checking';
    private const MAX_CHECKING = 200;
    private const MAX_TRIES = 3;
    /** Seconds to read the code of what changed, in the request that ends a scan. */
    private const BUDGET = 8.0;

    /** @var array<string, string|null> «kind|target» => its digest, read in this scan */
    private static array $digests = [];
    /** @var array<int, bool> change => its seal follows the one before it */
    private static array $trusted = [];
    private static float $deadline = 0.0;

    /** @return array<string, int> */
    public static function seen(): array
    {
        return array_map('intval', (array) get_option(self::OPTION_SEEN, []));
    }

    /**
     * A scan that began at $started ended: next time, only operations after it explain what is new.
     *
     * @param array<string, string> $partial kinds it could not read
     */
    public static function remember(int $started, array $partial): void
    {
        $seen = self::seen();
        foreach (Origin::KINDS as $kind) {
            if (!isset($partial[$kind])) {
                $seen[$kind] = $started;
            }
        }
        update_option(self::OPTION_SEEN, $seen, false);
    }

    /**
     * Every event with its origin and, when nobody confirmed a new plugin or version, its level raised.
     *
     * @param list<array<string, mixed>> $events
     * @param array<string, array{state: string, fp: string, back: int}> $known
     * @param array<string, array{fp: string, danger?: bool, quiet?: bool}> $items what the scan found
     * @param array<string, mixed> $job the scan
     * @param array<string, string> $partial
     * @return list<array<string, mixed>>
     */
    public static function label(array $events, array $known, array $items, array $job, array $partial): array
    {
        self::$digests = [];
        self::$trusted = [];
        self::$deadline = microtime(true) + self::BUDGET;
        $seen = self::seen();
        $rows = null;
        foreach ($events as $i => $e) {
            $kind = Diff::kindOf($e['id']);
            if (!in_array($e['event'], [Diff::NEW, Diff::CHANGED, Diff::BACK], true) || !Origin::applies($kind)) {
                continue;
            }
            $events[$i]['danger'] = !empty($items[$e['id']]['danger']);
            if (!isset($seen[$kind])) {
                $events[$i]['origin'] = Origin::BEFORE;
                continue;
            }
            $rows ??= self::rows((int) min($seen));
            $events[$i]['was'] = (string) ($known[$e['id']]['fp'] ?? '');
            $events[$i]['since'] = $seen[$kind];
            $events[$i]['official'] = self::official((string) $e['id'], $items, $job, $partial);
            $events[$i]['org'] = self::org((string) $e['id'], $job);
            $events[$i] = self::decide($events[$i], $rows);
        }

        return $events;
    }

    /**
     * @param array<string, mixed> $e
     * @param array<string, list<array<string, mixed>>> $rows by target
     * @return array<string, mixed> with «origin», «change» and its level
     */
    private static function decide(array $e, array $rows): array
    {
        [$kind, $target] = Origin::target((string) $e['id']);
        $since = gmdate('Y-m-d H:i:s', (int) $e['since']);
        $mine = array_values(array_filter($rows[self::key($kind, $target)] ?? [], static fn (array $r): bool => (string) $r['ran_at'] >= $since && self::usable($r)));
        $now = ['digest' => '', 'file' => '', 'official' => (bool) $e['official'], 'org' => (bool) $e['org']];
        if ($mine !== []) {
            $key = self::key($kind, $target);
            if (!array_key_exists($key, self::$digests)) {
                self::$digests[$key] = Changes::now($kind, $target, self::$deadline);
            }
            $now['digest'] = self::$digests[$key];
            if (in_array('edit', array_column($mine, 'op'), true)) {
                $now['file'] = Changes::fileNow($kind, $target, substr(Diff::keyOf((string) $e['id']), strlen($target) + 1));
            }
        }
        [$e['origin'], $e['change']] = Origin::decide(['id' => (string) $e['id'], 'event' => (string) $e['event'], 'fp' => (string) $e['fp']], (string) $e['was'], $mine, $now);
        $e['severity'] = Origin::severity(Diff::kindOf((string) $e['id']), $e['origin'], (string) $e['severity']);

        return $e;
    }

    /** @return array<string, list<array<string, mixed>>> the operations since then, newest first, by target */
    private static function rows(int $since): array
    {
        $out = [];
        foreach (Changes::since($since) as $r) {
            $out[self::key((string) $r['kind'], (string) $r['target'])][] = $r;
        }

        return $out;
    }

    private static function key(string $kind, string $target): string
    {
        return $kind . '|' . ($kind === 'user' ? strtolower($target) : $target);
    }

    /** An edited row, or one whose previous row was deleted, proves nothing. @param array<string, mixed> $r */
    private static function usable(array $r): bool
    {
        $id = (int) $r['id'];

        return self::$trusted[$id] ??= $r['state'] === Changes::PENDING || Changes::trusted($r);
    }

    /**
     * Whether every file of a plugin, theme or WordPress matches the official copy, as this scan read them.
     *
     * @param array<string, array{fp: string}> $items
     * @param array<string, mixed> $job
     * @param array<string, string> $partial
     */
    private static function official(string $id, array $items, array $job, array $partial): bool
    {
        if (!Origin::raisable(Diff::kindOf($id))) {
            return false;
        }
        [$kind, $target] = Origin::target($id);
        if ($kind === 'core') {
            if (isset($partial[Diff::CORE])) {
                return false;
            }
            foreach ($items as $item => $i) {
                // «extra» is often a file an older WordPress left; it is a finding of its own.
                if (str_starts_with((string) $item, Diff::CORE . '|') && $i['fp'] !== 'extra') {
                    return false;
                }
            }

            return true;
        }
        if (!self::org($id, $job)) {
            return false;
        }
        $prefix = ($kind === 'theme' ? Diff::THEME_FILE : Diff::PLUGIN_FILE) . '|' . $target . '/';
        foreach ($items as $item => $_) {
            if (str_starts_with((string) $item, $prefix)) {
                return false;
            }
        }

        return true;
    }

    /** This scan had the official copy to compare it with. @param array<string, mixed> $job */
    private static function org(string $id, array $job): bool
    {
        [$kind, $target] = Origin::target($id);

        return in_array($target, (array) ($job[$kind === 'theme' ? 'themes' : 'plugins']['compared'] ?? []), true);
    }

    /**
     * What was «being checked» in the last scan, and is known now.
     *
     * @param list<array<string, mixed>> $events this scan's, labelled
     * @param array<int, int> $written index of the event => its entry in Vigía's record
     * @return list<array<string, mixed>> the late ones, for the e-mail
     */
    public static function recheck(array $events, array $written): array
    {
        $late = [];
        $keep = [];
        $waiting = array_filter((array) get_option(self::OPTION_CHECKING, []), 'is_array');
        $rows = $waiting !== [] ? self::rows((int) min(array_column($waiting, 'since'))) : [];
        $ids = array_column($events, 'id');
        foreach ($waiting as $e) {
            $e = self::decide($e, $rows);
            if ($e['origin'] === Origin::CHECKING && ++$e['tries'] < self::MAX_TRIES) {
                $keep[] = $e;
                continue;
            }
            if ($e['origin'] === Origin::CHECKING) {
                $e['origin'] = Origin::UNCONFIRMED;
                $e['severity'] = Origin::severity(Diff::kindOf((string) $e['id']), $e['origin'], (string) $e['severity']);
            }
            Store::noteOrigin(Store::idOf((string) $e['id']), (int) $e['obs'], (string) $e['origin'], (int) $e['change']);
            if (!in_array($e['id'], $ids, true)) {
                $late[] = $e; // otherwise this scan already says something newer about it
            }
        }
        foreach ($events as $i => $e) {
            if (($e['origin'] ?? '') === Origin::CHECKING && isset($written[$i])) {
                $keep[] = $e + ['obs' => $written[$i], 'tries' => 0];
            }
        }
        if ($keep !== [] || $waiting !== []) {
            update_option(self::OPTION_CHECKING, array_slice($keep, 0, self::MAX_CHECKING), false);
        }

        return $late;
    }

    /**
     * Findings with their origin as it stands now: one that rests on an operation whose row was edited or
     * deleted is «unconfirmed» again, whatever was written.
     *
     * @param list<array<string, mixed>> $findings as Store::findings() gives them
     * @return list<array<string, mixed>> each with «origin», «change» (the operation, or null), «mine» (who said
     *     it was them, or null), «can_mine» and its level
     */
    public static function of(array $findings): array
    {
        $notes = Store::originNotes(array_values(array_unique(array_map(static fn (array $f): int => (int) $f['item_id'], $findings))));
        $changes = Changes::rows(array_values(array_unique(array_filter(array_column($notes, 'change')))));
        foreach ($findings as $i => $f) {
            $note = $notes[(int) $f['id']] ?? null;
            $origin = $note['origin'] ?? '';
            $kind = (string) $f['kind'];
            if ($origin === '' && Origin::applies($kind) && !($kind === Diff::ADMIN && $f['event'] === Diff::CHANGED)) {
                $origin = Origin::BEFORE;
            }
            $change = $changes[$note['change'] ?? 0] ?? null;
            if (($note['change'] ?? 0) > 0 && $origin !== Origin::CHECKING && ($change === null || !Changes::trusted($change))) {
                $origin = Origin::UNCONFIRMED;
                $change = null;
            }
            $findings[$i]['origin'] = $origin;
            $findings[$i]['change'] = $change;
            $findings[$i]['mine'] = $note['mine'] ?? null;
            $findings[$i]['can_mine'] = $findings[$i]['mine'] === null && Origin::closable($origin);
            $findings[$i]['severity'] = $f['event'] === Diff::RESTORE ? $f['severity'] : Origin::severity($kind, $origin, (string) $f['severity']);
        }

        return $findings;
    }

    /**
     * «It was me»: this person, who has just confirmed it is them, answers for these findings.
     *
     * @param list<int> $findings
     * @return int how many
     */
    public static function accept(array $findings, \WP_User $user, string $how): int
    {
        $done = 0;
        foreach ($findings === [] ? [] : self::of(Store::findings(count($findings), $findings)) as $f) {
            if ($f['can_mine']) {
                Store::noteMine((int) $f['item_id'], (int) $f['id'], $how, (string) $user->user_login);
                $done++;
            }
        }
        if ($done > 0) {
            $ip = \DracoInsomnis\Shield\Guard::clientIp();
            \DracoInsomnis\Shield\Store::ensureTables();
            \DracoInsomnis\Shield\Store::log($ip, $ip, 'guardia:mine', ['score' => 0, 'verdict' => 'human', 'reasons' => ['guardia']], '', ['findings' => $done, 'username' => (string) $user->user_login, 'how' => $how, 'seal' => Seal::short(Store::seal())]);
        }

        return $done;
    }

    /** The passkey, the login app or the e-mail code. */
    public static function how(string $how): string
    {
        $labels = [
            'passkey' => __('passkey', 'draco-insomnis'),
            'app' => __('login app', 'draco-insomnis'),
            'email' => __('code by e-mail', 'draco-insomnis'),
        ];

        return $labels[$how] ?? $how;
    }

    /**
     * The origin in words.
     *
     * @param array<string, mixed>|null $change the operation, when there is one
     */
    public static function text(string $origin, ?array $change): string
    {
        $who = (string) ($change['user_login'] ?? '');
        switch ($origin) {
            case Origin::CONFIRMED:
                /* translators: 1: user name, 2: date and time (UTC), 3: how: passkey, login app or code by e-mail */
                return sprintf(__('Confirmed by %1$s, %2$s UTC, %3$s', 'draco-insomnis'), $who, substr((string) ($change['ran_at'] ?? ''), 0, 16), self::how((string) ($change['confirmed_with'] ?? '')));
            case Origin::OFFICIAL:
                return ($change['via'] ?? '') === 'cron' ? __('Automatic update, matches the official copy', 'draco-insomnis') : __('Matches the official copy', 'draco-insomnis');
            case Origin::DECLARED:
                return ($change['via'] ?? '') === 'cli' ? __('Done from the server\'s command line (WP-CLI)', 'draco-insomnis') : __('Automatic, done by a scheduled task: there is no official copy to compare it with', 'draco-insomnis');
            case Origin::PERSON:
                /* translators: %s: user name */
                return sprintf(__('Done by %s, not confirmed', 'draco-insomnis'), $who);
            case Origin::UNCONFIRMED:
                return __('Changed without confirmation', 'draco-insomnis');
            case Origin::BEFORE:
                return __('From before this record', 'draco-insomnis');
            case Origin::CHECKING:
                return __('Being checked', 'draco-insomnis');
        }

        return '';
    }
}
