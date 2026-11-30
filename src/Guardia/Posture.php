<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

/**
 * The security posture score (docs/adr/0006), without WordPress: from facts Draco already has, a score
 * from 100 down, its grade, and the causes with their points.
 *
 * Only subtraction, each area with a ceiling; an open critical problem caps the grade at D; what could
 * not be checked is listed apart and changes nothing.
 */
final class Posture
{
    /** Causes: the key the screen turns into a sentence and a link. */
    public const MFA_OFF = 'mfa_off';
    public const NO_BACKUP_CODES = 'no_backup_codes';
    public const NEW_ADMINS = 'new_admins';
    public const CRITICAL = 'critical';
    public const HIGH = 'high';
    public const MEDIUM = 'medium';
    public const PHP_EOL = 'php_eol';
    public const CORE_UPDATE = 'core_update';
    public const VULN_CRITICAL = 'vuln_critical';
    public const NO_HTTPS = 'no_https';
    /** A downloadable copy of wp-config.php or of the database (Exposure::BACKUP is any other copy). */
    public const SECRET_COPY = 'secret_copy';

    /** Facts that could not be checked (listed as «not checked»). */
    public const UNCHECKED_GUARDIA = 'guardia';
    public const UNCHECKED_EXPOSURE = 'exposure';
    public const UNCHECKED_VULNS = 'vulns';
    public const UNCHECKED_CORE = 'core';

    /** Points of each exposure check (Exposure::*). */
    public const EXPOSURE_POINTS = [Exposure::ENV => 25, Exposure::GIT => 25, self::SECRET_COPY => 20, Exposure::BACKUP => 10, Exposure::LISTING => 10, Exposure::USERS => 10, Exposure::VERSION => 5];

    /** The highest score a site with an open critical problem can show (grade D). */
    public const CAP = 64;

    /**
     * @param array{
     *   mfa?: bool|null, no_codes?: int, new_admins?: int,
     *   findings?: array{critical?: int, high?: int, medium?: int}|null,
     *   exposure?: list<string>|null,
     *   php_eol?: bool|null, core_update?: bool|null, vuln_critical?: int|null, https?: bool
     * } $f mfa: whether Draco's two-step login applies to administrators; findings null: Guardia has no
     *   baseline; exposure: the checks open now (null: not checked); vuln_critical null: that check is off
     * @return array{score: int, raw: int, grade: string, risk: string, capped: bool, causes: list<array{key: string, points: int, count: int}>, unchecked: list<string>}
     *   grade '' and risk 'unknown' while Guardia has no baseline
     */
    public static function score(array $f): array
    {
        $causes = [];
        $unchecked = [];
        $add = static function (string $key, int $points, int $count = 1) use (&$causes): void {
            if ($points > 0) {
                $causes[] = ['key' => $key, 'points' => $points, 'count' => $count];
            }
        };

        if (($f['mfa'] ?? null) === false) {
            $add(self::MFA_OFF, 15);
        }
        if ((int) ($f['no_codes'] ?? 0) > 0) {
            $add(self::NO_BACKUP_CODES, 5, (int) $f['no_codes']);
        }
        $newAdmins = (int) ($f['new_admins'] ?? 0);
        $add(self::NEW_ADMINS, min(20, 10 * $newAdmins), $newAdmins);

        $findings = $f['findings'] ?? null;
        if ($findings === null) {
            $unchecked[] = self::UNCHECKED_GUARDIA;
            $findings = [];
        }
        $crit = (int) ($findings['critical'] ?? 0);
        $add(self::CRITICAL, min(36, 12 * $crit), $crit);
        $high = (int) ($findings['high'] ?? 0);
        $add(self::HIGH, min(20, 5 * $high), $high);
        $medium = (int) ($findings['medium'] ?? 0);
        $add(self::MEDIUM, min(10, 2 * $medium), $medium);

        $exposure = $f['exposure'] ?? null;
        if ($exposure === null) {
            $unchecked[] = self::UNCHECKED_EXPOSURE;
            $exposure = [];
        }
        // README and VERSION say the same thing (which software runs): counted once.
        $open = array_values(array_unique(array_map(static fn (string $c): string => $c === Exposure::README ? Exposure::VERSION : $c, $exposure)));
        foreach (self::EXPOSURE_POINTS as $check => $points) {
            if (in_array($check, $open, true)) {
                $add($check, $points);
            }
        }

        if (($f['php_eol'] ?? null) === true) {
            $add(self::PHP_EOL, 20);
        }
        $core = $f['core_update'] ?? null;
        if ($core === null) {
            $unchecked[] = self::UNCHECKED_CORE;
        } elseif ($core) {
            $add(self::CORE_UPDATE, 15);
        }
        $vulns = $f['vuln_critical'] ?? null;
        if ($vulns === null) {
            $unchecked[] = self::UNCHECKED_VULNS;
        } else {
            $add(self::VULN_CRITICAL, min(45, 15 * (int) $vulns), (int) $vulns);
        }
        if (($f['https'] ?? true) === false) {
            $add(self::NO_HTTPS, 10);
        }

        $raw = max(0, 100 - array_sum(array_column($causes, 'points')));
        $critical = $crit > 0 || (int) $vulns > 0 || array_intersect([Exposure::ENV, Exposure::GIT, self::SECRET_COPY], $open) !== [];
        $score = $critical ? min($raw, self::CAP) : $raw;
        usort($causes, static fn (array $a, array $b): int => $b['points'] <=> $a['points']);
        // Without Guardia's baseline most of the site was not looked at: no grade, only the points
        // (on the owner's sites, one with nothing checked came out «A+»).
        $incomplete = in_array(self::UNCHECKED_GUARDIA, $unchecked, true);

        return [
            'score' => $score, 'raw' => $raw, 'grade' => $incomplete ? '' : self::grade($score), 'risk' => $incomplete ? 'unknown' : self::risk($score),
            'capped' => $critical && $raw > self::CAP, 'causes' => $causes, 'unchecked' => $unchecked,
        ];
    }

    public static function grade(int $score): string
    {
        foreach ([95 => 'A+', 90 => 'A', 80 => 'B', 65 => 'C', 50 => 'D'] as $min => $grade) {
            if ($score >= $min) {
                return $grade;
            }
        }

        return 'F';
    }

    /** low, medium, high or critical. */
    public static function risk(int $score): string
    {
        return $score >= 90 ? 'low' : ($score >= 65 ? 'medium' : ($score >= 50 ? 'high' : 'critical'));
    }

    /**
     * The history kept after each scan: the newest $max, oldest first.
     *
     * @param list<array{at: int, score: int}> $history
     * @return list<array{at: int, score: int}>
     */
    public static function remember(array $history, int $at, int $score, int $max = 12): array
    {
        $history[] = ['at' => $at, 'score' => $score];

        return array_values(array_slice($history, -$max));
    }
}
