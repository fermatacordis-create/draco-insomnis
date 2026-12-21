<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

/**
 * Guardia's e-mail (docs/adr/0001): one message per scan that found something worth a look, to the
 * site's address and the administrators' recovery addresses. Also written to Draco's log.
 */
final class Alerts
{
    public const OPTION = 'draco_guardia_alerts';
    /** E-mails a day at most: the findings stay on screen anyway. */
    private const PER_DAY = 6;
    /** Lines listed in the e-mail. */
    public const LINES = 10;
    private const ORDER = [Diff::INFO => 0, Diff::MEDIUM => 1, Diff::HIGH => 2, Diff::CRITICAL_LEVEL => 3];

    /**
     * Pure: the events worth an e-mail, worst first. In a baseline only what is already high (a modified
     * core file, dangerous code in uploads); afterwards anything medium or worse. Never «gone».
     *
     * By origin (docs/adr/0024): what nobody answered for goes first, then what a person did unasked and
     * what was automatic, which are listed whatever their level when they bring a plugin or a version. What
     * was confirmed or is the official copy is not listed, unless its code is dangerous.
     *
     * @param list<array{id: string, event: string, state: string, back: int, severity: string, fp: string, origin?: string, change?: int, danger?: bool}> $events
     * @return list<array{id: string, event: string, state: string, back: int, severity: string, fp: string, origin?: string, change?: int, danger?: bool}>
     */
    public static function worth(array $events, bool $restore): array
    {
        $out = [];
        foreach ($events as $e) {
            $level = self::ORDER[$e['severity']] ?? 0;
            if ($e['event'] === Diff::GONE || ($restore && $e['event'] === Diff::BACK)) {
                continue;
            }
            $origin = (string) ($e['origin'] ?? '');
            if (Origin::settled($origin, !empty($e['danger']))) {
                continue;
            }
            $listed = in_array($origin, [Origin::PERSON, Origin::DECLARED], true) && Origin::raisable(Diff::kindOf($e['id']));
            if ($listed || ($e['event'] === Diff::BASELINE ? $level >= self::ORDER[Diff::HIGH] : $level >= self::ORDER[Diff::MEDIUM])) {
                $out[] = $e;
            }
        }
        usort($out, static fn (array $a, array $b): int => [Origin::rank($a['origin'] ?? ''), self::ORDER[$b['severity']] ?? 0] <=> [Origin::rank($b['origin'] ?? ''), self::ORDER[$a['severity']] ?? 0]);

        return $out;
    }

    /**
     * Pure: how many changes were confirmed or are the official copy: one line of the e-mail.
     *
     * @param list<array{event: string, origin?: string, danger?: bool}> $events
     */
    public static function settled(array $events): int
    {
        return count(array_filter($events, static fn (array $e): bool => Origin::settled((string) ($e['origin'] ?? ''), !empty($e['danger']))));
    }

    public static function enabled(): bool
    {
        return get_option(self::OPTION, 'yes') === 'yes';
    }

    /** @return list<string> the site's address and every administrator's recovery addresses, at most 10 */
    public static function recipients(): array
    {
        $out = [];
        $add = static function (string $email) use (&$out): void {
            $email = strtolower(trim($email));
            if (is_email($email) && !in_array($email, $out, true)) {
                $out[] = $email;
            }
        };
        $add((string) get_option('admin_email'));
        foreach (get_users(['role' => 'administrator', 'fields' => 'ID', 'number' => 50]) as $id) {
            foreach (\DracoInsomnis\Login\Recovery::emails((int) $id) as $email) {
                $add($email);
            }
        }

        return array_slice($out, 0, 10);
    }

    /**
     * Sends the e-mail for one scan. Returns how many addresses it went to (0: nothing to say, switched
     * off or over the daily limit).
     *
     * @param list<array{id: string, event: string, state: string, back: int, severity: string, fp: string, origin?: string, change?: int, danger?: bool}> $events all events of the scan
     * @param array<string, string> $labels
     */
    public static function send(array $events, array $labels, bool $restore): int
    {
        $worth = self::worth($events, $restore);
        if (($worth === [] && !$restore) || !self::enabled()) {
            return 0;
        }
        \DracoInsomnis\Shield\Store::ensureTables();
        $ip = '0.0.0.0';
        \DracoInsomnis\Shield\Store::log($ip, $ip, 'guardia:alert', ['score' => 0, 'verdict' => 'human', 'reasons' => ['guardia']], '', [
            'findings' => count($worth),
            'worst' => $worth[0]['severity'] ?? Diff::MEDIUM,
            'restore' => $restore,
            'items' => implode(', ', array_slice(array_column($worth, 'id'), 0, 5)),
        ]);
        if (\DracoInsomnis\Shield\Store::bump('draco_guardia_mail_' . gmdate('Ymd'), DAY_IN_SECONDS) > self::PER_DAY) {
            return 0;
        }
        $to = self::recipients();
        if ($to === []) {
            return 0;
        }
        $site = wp_specialchars_decode((string) get_bloginfo('name'), ENT_QUOTES);
        $title = __('Vigía found changes to review', 'draco-insomnis');
        $intro = $restore
            ? __('Many items came back at once: it looks like a restored backup. If you did not restore one, look at the list in Vigía.', 'draco-insomnis')
            /* translators: 1: number of findings, 2: site name */
            : sprintf(__('The last scan of %2$s found %1$d things worth a look:', 'draco-insomnis'), count($worth), $site);
        $lines = [];
        $kinds = Admin::kinds();
        $listed = array_slice($worth, 0, self::LINES);
        $changes = Changes::rows(array_values(array_filter(array_map(static fn (array $e): int => (int) ($e['change'] ?? 0), $listed))));
        foreach ($listed as $e) {
            $origin = in_array($e['origin'] ?? '', ['', Origin::BEFORE], true) ? '' : ' · ' . Origins::text((string) $e['origin'], $changes[(int) ($e['change'] ?? 0)] ?? null);
            $lines[] = Admin::severityLabel($e['severity']) . ' · ' . Admin::eventLabel($e['event'], (int) $e['back']) . ' · ' . ($kinds[Diff::kindOf($e['id'])] ?? Diff::kindOf($e['id'])) . ' · ' . ($labels[$e['id']] ?? Diff::keyOf($e['id'])) . $origin;
        }
        if (count($worth) > self::LINES) {
            /* translators: %d: number of findings not listed */
            $lines[] = sprintf(__('… and %d more.', 'draco-insomnis'), count($worth) - self::LINES);
        }
        $settled = self::settled($events);
        if ($settled > 0) {
            /* translators: %d: number of changes */
            $lines[] = sprintf(_n('Also: %d change confirmed by the person who made it, or equal to the official copy.', 'Also: %d changes confirmed by the person who made them, or equal to the official copy.', $settled, 'draco-insomnis'), $settled);
        }
        $tail = __('Vigía only looks: nothing was changed or deleted. «Changed without confirmation» means that Draco does not know who did it, not that it is an attack: a file you uploaded by FTP looks the same. Check it and, if it was you, press «It was me» in Vigía. Something that comes back after you removed it is the sign of an intrusion that rebuilds itself.', 'draco-insomnis');
        /* translators: %s: the first characters of a SHA-256 */
        $tail .= ' ' . sprintf(__('Seal of Vigía\'s record after this scan: %s. Vigía checks that the record still leads to it.', 'draco-insomnis'), Seal::short(Store::seal()));
        if (Changes::seal() !== '') {
            /* translators: %s: the first characters of a SHA-256 */
            $tail .= ' ' . sprintf(__('Seal of the record of operations: %s.', 'draco-insomnis'), Seal::short(Changes::seal()));
        }
        $url = admin_url('admin.php?page=' . Admin::SLUG);
        $plain = $intro . "\n\n" . implode("\n", $lines) . "\n\n" . $tail . "\n\n" . $url;
        $sent = 0;
        foreach ($to as $email) {
            $ok = \DracoInsomnis\Mail\Template::send($email, sprintf('[%s] %s', $site, $title), $plain, $title, array_merge([$intro], $lines), [
                'tone' => 'orange', 'url' => $url, 'button' => __('Open Vigía', 'draco-insomnis'), 'after' => [$tail],
            ]);
            $sent += $ok ? 1 : 0;
        }

        return $sent;
    }
}
