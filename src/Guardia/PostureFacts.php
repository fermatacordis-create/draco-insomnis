<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

use DracoInsomnis\Admin\Overview;
use DracoInsomnis\Login\AppFactor;
use DracoInsomnis\Login\Mfa;

defined('ABSPATH') || exit;

/**
 * The facts of the security posture score (docs/adr/0006), read from what Draco already keeps: no
 * request leaves the site, nothing is written except the short history kept after each scan.
 */
final class PostureFacts
{
    public const OPTION_HISTORY = 'draco_guardia_sps_history';

    /** @return array<string, mixed> the facts Posture::score() takes */
    public static function collect(): array
    {
        return [
            'mfa' => Mfa::active(),
            'no_codes' => self::adminsWithoutCodes(),
            'new_admins' => self::newAdmins(),
            'findings' => self::findings(),
            'exposure' => self::exposure(),
            'php_eol' => Overview::phpState(PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION, time()) === 'ended',
            'core_update' => self::coreUpdate(),
            'vuln_critical' => self::criticalVulnerabilities(),
            'https' => str_starts_with((string) home_url('/'), 'https://'),
        ];
    }

    /** @return array{score: int, raw: int, grade: string, risk: string, capped: bool, causes: list<array{key: string, points: int, count: int}>, unchecked: list<string>} */
    public static function score(): array
    {
        return Posture::score(self::collect());
    }

    /** Keeps the score after a scan (the last 12), for the trend on the screen. */
    public static function remember(): void
    {
        $history = get_option(self::OPTION_HISTORY, []);
        update_option(self::OPTION_HISTORY, Posture::remember(is_array($history) ? $history : [], time(), self::score()['score']), false);
    }

    /** @return list<array{at: int, score: int}> */
    public static function history(): array
    {
        $h = get_option(self::OPTION_HISTORY, []);

        return is_array($h) ? array_values(array_filter($h, static fn ($r): bool => is_array($r) && isset($r['at'], $r['score']))) : [];
    }

    private static function adminsWithoutCodes(): int
    {
        $n = 0;
        foreach (get_users(['role' => 'administrator', 'fields' => 'ID', 'number' => 100]) as $id) {
            if (AppFactor::enabled((int) $id) && AppFactor::remaining((int) $id) === 0) {
                $n++;
            }
        }

        return $n;
    }

    /** Administrators Guardia reported as new, still there, and nobody handled or marked as expected. */
    private static function newAdmins(): int
    {
        global $wpdb;
        if (Scanner::last() === null) {
            return 0;
        }

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Guardia's own table
        return (int) $wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM %i WHERE kind = 'admin' AND origin = 'new' AND state <> 'missing' AND remediation = 'none'", Store::items()));
    }

    /**
     * Open findings by level: the latest observation of each item still there and not handled. Baseline
     * items count only until the baseline is reviewed; administrators and exposures count elsewhere.
     *
     * @return array{critical: int, high: int, medium: int}|null null when there is no baseline yet
     */
    private static function findings(): ?array
    {
        global $wpdb;
        if (Scanner::last() === null) {
            return null;
        }
        $reviewed = get_option(Store::OPTION_REVIEWED, '') !== '';
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Guardia's own tables
        $rows = (array) $wpdb->get_results($wpdb->prepare(
            "SELECT o.event, o.severity FROM %i i JOIN %i o ON o.id = (SELECT MAX(x.id) FROM %i x WHERE x.item_id = i.id AND x.event IN ('baseline', 'new', 'changed', 'back', 'restore'))
             WHERE i.kind NOT IN ('admin', 'exposure') AND i.state <> 'missing' AND i.remediation = 'none'
             AND NOT (i.kind IN ('plugin', 'version') AND EXISTS (SELECT 1 FROM %i m WHERE m.item_id = i.id AND m.event = 'mine' AND m.id > o.id))", // «It was me» (docs/adr/0024)
            Store::items(),
            Store::observations(),
            Store::observations(),
            Store::observations()
        ), ARRAY_A);
        $out = ['critical' => 0, 'high' => 0, 'medium' => 0];
        foreach ($rows as $r) {
            if ((string) $r['event'] === Diff::BASELINE && $reviewed) {
                continue;
            }
            $level = (string) $r['severity'] === Diff::CRITICAL_LEVEL ? 'critical' : (string) $r['severity'];
            if (isset($out[$level])) {
                $out[$level]++;
            }
        }

        return $out;
    }

    /** @return list<string>|null the exposure checks open now; null when they were not checked */
    private static function exposure(): ?array
    {
        global $wpdb;
        $last = Scanner::last();
        if ($last === null || get_option(Store::OPTION_EXPOSURE, '') === '' || isset($last['partial'][Diff::EXPOSURE])) {
            return null;
        }
        $out = [];
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Guardia's own table
        foreach ((array) $wpdb->get_results($wpdb->prepare("SELECT item_key, fingerprint FROM %i WHERE kind = 'exposure' AND state <> 'missing' AND remediation = 'none'", Store::items()), ARRAY_A) as $r) {
            $check = Exposure::checkOf((string) $r['fingerprint']);
            if ($check === Exposure::BACKUP && Exposure::secretCopy(basename((string) $r['item_key']))) {
                $check = Posture::SECRET_COPY;
            }
            if ($check !== '') {
                $out[] = $check;
            }
        }

        return array_values(array_unique($out));
    }

    /** True when WordPress has a newer release waiting; null when WordPress has not checked. */
    private static function coreUpdate(): ?bool
    {
        $t = get_site_transient('update_core');
        if (!is_object($t) || !isset($t->updates) || !is_array($t->updates)) {
            return null;
        }
        global $wp_version;
        foreach ($t->updates as $u) {
            if (is_object($u) && ($u->response ?? '') === 'upgrade' && version_compare((string) ($u->current ?? ''), (string) $wp_version, '>')) {
                return true;
            }
        }

        return false;
    }

    /** Installed software with a critical known vulnerability; null when that check is off or has no result. */
    private static function criticalVulnerabilities(): ?int
    {
        if (!Advisories\Advisories::enabled()) {
            return null;
        }
        $res = Advisories\Advisories::result();
        if ($res === null) {
            return null;
        }

        return count(array_filter((array) $res['items'], static fn ($f): bool => is_array($f) && (string) ($f['severity'] ?? '') === Diff::CRITICAL_LEVEL));
    }
}
