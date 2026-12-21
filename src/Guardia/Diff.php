<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

/**
 * Guardia's core, without WordPress (docs/adr/0001): what one scan means for each watched item.
 *
 * Persistence is a sequence, not a difference between two snapshots: an item has to be seen, then
 * found missing, then seen again. The first scan is the baseline: what is there is accepted and listed
 * once for review; afterwards only what is new, changes or comes back is reported.
 */
final class Diff
{
    /** Kinds of item. */
    public const ADMIN = 'admin';
    public const PLUGIN = 'plugin';
    public const MU_PLUGIN = 'mu_plugin';
    public const DROPIN = 'dropin';
    public const CRITICAL = 'critical';
    public const UPLOAD_PHP = 'upload_php';
    public const CRON = 'cron';
    public const CORE = 'core';
    /** docs/adr/0004: a file of a wordpress.org plugin that differs from the release, or is not part of it. */
    public const PLUGIN_FILE = 'plugin_file';
    /** docs/adr/0004: code injected into a post or a widget, and the site's address options. */
    public const DB = 'db';
    /** docs/adr/0005: what the site shows to the web (.env, .git, backups, folder lists, user names, versions). */
    public const EXPOSURE = 'exposure';
    /** docs/adr/0011: a file of the active theme (or its parent) that differs from the release, or changed since the baseline. */
    public const THEME_FILE = 'theme_file';
    /** docs/adr/0011: what the home page sends a visitor: where its code comes from, and the marks of ClickFix. */
    public const PAGE = 'page';
    /** docs/adr/0024: the installed version of WordPress and of each theme, as an active plugin's is in PLUGIN. */
    public const VERSION = 'version';

    /** States. */
    public const PRESENT = 'present';
    public const MISSING = 'missing';
    public const REAPPEARED = 'reappeared';

    /** Events of one scan. */
    public const BASELINE = 'baseline';
    public const NEW = 'new';
    public const CHANGED = 'changed';
    public const GONE = 'gone';
    public const BACK = 'back';
    public const RESTORE = 'restore';

    /** Severities. */
    public const INFO = 'info';
    public const MEDIUM = 'medium';
    public const HIGH = 'high';
    public const CRITICAL_LEVEL = 'critical';

    /** This many items back in the same scan look like a restored backup: one finding to review. */
    public const RESTORE_AT = 5;

    /**
     * @param array<string, array{state: string, fp: string, back: int}> $known   «kind|key» => what was stored
     * @param array<string, array{fp: string, danger?: bool, quiet?: bool}>             $seen    «kind|key» => what this scan found
     * @param bool $baseline true when nothing is stored yet (first scan)
     * @return list<array{id: string, event: string, state: string, back: int, severity: string, fp: string}>
     */
    public static function compare(array $known, array $seen, bool $baseline): array
    {
        $out = [];
        foreach ($seen as $id => $now) {
            $fp = (string) $now['fp'];
            $danger = !empty($now['danger']);
            // An uploads PHP file that cannot do anything (an index.php «Silence is golden», static HTML): a note.
            $quiet = !$danger && !empty($now['quiet']) && self::kindOf($id) === self::UPLOAD_PHP;
            if (!isset($known[$id])) {
                $event = $baseline ? self::BASELINE : self::NEW;
                $out[] = ['id' => $id, 'event' => $event, 'state' => self::PRESENT, 'back' => 0, 'severity' => $baseline || $quiet ? ($danger ? self::HIGH : self::INFO) : self::newSeverity(self::kindOf($id), $danger, $fp), 'fp' => $fp];
                continue;
            }
            $was = $known[$id];
            if ($was['state'] === self::MISSING) {
                $back = (int) $was['back'] + 1;
                // A scheduled hook with no code cannot run anything, however often it comes back: a note.
                // WP-Cron puts back a recurring task it was running while it was being taken off.
                $severity = self::kindOf($id) === self::CRON ? self::INFO : self::backSeverity($back);
                $out[] = ['id' => $id, 'event' => self::BACK, 'state' => self::REAPPEARED, 'back' => $back, 'severity' => $severity, 'fp' => $fp];
                continue;
            }
            if ($fp !== '' && $was['fp'] !== '' && $fp !== $was['fp']) {
                $out[] = ['id' => $id, 'event' => self::CHANGED, 'state' => $was['state'], 'back' => (int) $was['back'], 'severity' => self::changedSeverity(self::kindOf($id), $danger), 'fp' => $fp];
            }
        }
        foreach ($known as $id => $was) {
            if (!isset($seen[$id]) && $was['state'] !== self::MISSING) {
                $out[] = ['id' => $id, 'event' => self::GONE, 'state' => self::MISSING, 'back' => (int) $was['back'], 'severity' => self::INFO, 'fp' => $was['fp']];
            }
        }

        return $out;
    }

    /**
     * A scheduled task without code that the owner took off and that is back: WP-Cron was running it
     * while it was being taken off and put it back when it finished (sant-francesc.eu, 3-dic-2026). It
     * is taken off again: the event becomes «unscheduled», the item stays missing and unscheduled, and
     * «Schedule again» keeps working.
     *
     * @param list<array{id: string, event: string, state: string, back: int, severity: string, fp: string}> $events
     * @param array<string, array{state: string, fp: string, back: int, rem?: string}> $known
     * @return array{0: list<array{id: string, event: string, state: string, back: int, severity: string, fp: string}>, 1: list<string>} events, hooks to take off
     */
    public static function takenOffAgain(array $events, array $known): array
    {
        $again = [];
        foreach ($events as $i => $e) {
            if ($e['event'] !== self::BACK || self::kindOf($e['id']) !== self::CRON || ($known[$e['id']]['rem'] ?? '') !== Remediation::UNSCHEDULED) {
                continue;
            }
            $events[$i] = ['id' => $e['id'], 'event' => Remediation::UNSCHEDULE, 'state' => self::MISSING, 'back' => (int) ($known[$e['id']]['back'] ?? 0), 'severity' => self::INFO, 'fp' => $e['fp']];
            $again[] = self::keyOf($e['id']);
        }

        return [$events, $again];
    }

    /**
     * Many items back at once is a restored backup, not an attack that brings each one back: the
     * individual events stay (states and counts must be right) but are not alerted one by one.
     *
     * @param list<array{event: string}> $events
     */
    public static function looksLikeRestore(array $events): bool
    {
        return count(array_filter($events, static fn (array $e): bool => $e['event'] === self::BACK)) >= self::RESTORE_AT;
    }

    public static function kindOf(string $id): string
    {
        return (string) strstr($id, '|', true);
    }

    public static function keyOf(string $id): string
    {
        return (string) substr((string) strstr($id, '|'), 1);
    }

    /** Something new after the baseline. */
    private static function newSeverity(string $kind, bool $danger, string $fp = ''): string
    {
        // docs/adr/0005: a version string is a note; a folder list, user names or readme.html, medium.
        if ($kind === self::EXPOSURE && !$danger) {
            return str_starts_with($fp, Exposure::VERSION . ':') ? self::INFO : self::MEDIUM;
        }
        if ($danger || in_array($kind, [self::ADMIN, self::MU_PLUGIN, self::DROPIN, self::DB], true)) {
            return self::HIGH;
        }

        // A scheduled hook that no code handles cannot run anything: only a note. A page that loads code
        // from a site it did not use before is worth a look (docs/adr/0011).
        return in_array($kind, [self::UPLOAD_PHP, self::PLUGIN_FILE, self::THEME_FILE, self::PAGE], true) ? self::MEDIUM : self::INFO;
    }

    /** Once medium, twice high, three times or more critical. */
    public static function backSeverity(int $back): string
    {
        return $back >= 3 ? self::CRITICAL_LEVEL : ($back === 2 ? self::HIGH : self::MEDIUM);
    }

    /** A new version is a note: its origin says whether it is more (docs/adr/0024). So is an administrator's new e-mail. */
    private static function changedSeverity(string $kind, bool $danger): string
    {
        if ($danger || $kind === self::DB) {
            return self::HIGH;
        }

        return in_array($kind, [self::CRITICAL, self::MU_PLUGIN, self::DROPIN, self::PLUGIN_FILE, self::THEME_FILE], true) ? self::MEDIUM : self::INFO;
    }

    /** Dangerous calls in a PHP file found where only images and documents belong. */
    public static function dangerous(string $code): bool
    {
        return preg_match('/\b(eval|assert|gzinflate|gzuncompress|str_rot13|shell_exec|passthru|proc_open|popen|system)\s*\(|base64_decode\s*\(\s*\$|preg_replace\s*\(\s*[\'"].*\/e[\'"]|\$_(POST|GET|REQUEST|COOKIE)\s*\[[^\]]*\]\s*\(/i', $code) === 1;
    }
}
