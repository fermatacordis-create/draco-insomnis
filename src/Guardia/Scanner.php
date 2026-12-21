<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

defined('ABSPATH') || exit;

/**
 * One Guardia scan: inventory → compare with what is stored → store → e-mail (docs/adr/0001). Read only
 * on the site. «Scan now» does it in one request; the scheduled scan (twice a day) reads files in slices
 * of a few seconds, one request after another, and finishes in the request that reads the last one.
 */
final class Scanner
{
    public const HOOK = 'draco_guardia_scan';
    public const HOOK_STEP = 'draco_guardia_step';
    public const OPTION_AUTO = 'draco_guardia_auto';
    private const OPTION_JOB = 'draco_guardia_job';
    private const LOCK = 'draco_guardia_lock';
    private const LOCK_TTL = 300;
    /** Seconds of reading per scheduled request, at most. */
    private const BUDGET = 20;
    /** A job older than this is started again (a step was lost, or the files changed under it for too long). */
    private const JOB_MAX_AGE = 6 * HOUR_IN_SECONDS;

    public static function register(): void
    {
        add_action(self::HOOK, [self::class, 'tick']);
        add_action(self::HOOK_STEP, [self::class, 'step']);
        add_action('init', [self::class, 'schedule']);
    }

    public static function autoEnabled(): bool
    {
        return get_option(self::OPTION_AUTO, 'yes') === 'yes';
    }

    /** Twice a day once there is a baseline (taken by a person, who then reviews it) and it is switched on. */
    public static function schedule(): void
    {
        $wanted = self::autoEnabled() && self::last() !== null;
        $next = wp_next_scheduled(self::HOOK);
        if ($wanted && $next === false) {
            wp_schedule_event(time() + HOUR_IN_SECONDS, 'twicedaily', self::HOOK);
        } elseif (!$wanted && $next !== false) {
            self::unschedule();
        }
    }

    public static function unschedule(): void
    {
        wp_clear_scheduled_hook(self::HOOK);
        wp_clear_scheduled_hook(self::HOOK_STEP);
        delete_option(self::OPTION_JOB);
    }

    /** @return int|false when the next scheduled scan starts */
    public static function next()
    {
        return wp_next_scheduled(self::HOOK);
    }

    /** True while a scheduled scan is half done. */
    public static function inProgress(): bool
    {
        return is_array(get_option(self::OPTION_JOB, null));
    }

    /**
     * The whole scan now («Scan now»).
     *
     * @return array<string, mixed>|null null when another scan is running
     */
    public static function run(): ?array
    {
        if (!self::lock()) {
            return null;
        }
        try {
            delete_option(self::OPTION_JOB);
            wp_clear_scheduled_hook(self::HOOK_STEP);
            $job = Inventory::start();
            Inventory::advance($job, INF);

            return self::finish($job, false);
        } finally {
            delete_transient(self::LOCK);
        }
    }

    /** A follow-up slice only resumes a job: one left over after the job finished must not start a new scan. */
    public static function step(): void
    {
        if (self::inProgress()) {
            self::tick();
        }
    }

    /** One scheduled slice: start or resume the job, read for a few seconds, finish or schedule the next slice. */
    public static function tick(): void
    {
        if (!self::autoEnabled() || !self::lock()) {
            return;
        }
        try {
            $job = get_option(self::OPTION_JOB, null);
            if (!is_array($job) || (int) ($job['started'] ?? 0) < time() - self::JOB_MAX_AGE) {
                $job = Inventory::start();
            }
            if (Inventory::advance($job, microtime(true) + self::budget())) {
                delete_option(self::OPTION_JOB);
                wp_clear_scheduled_hook(self::HOOK_STEP);
                self::finish($job, true);

                return;
            }
            update_option(self::OPTION_JOB, $job, false);
            if (!wp_next_scheduled(self::HOOK_STEP)) {
                wp_schedule_single_event(time() + MINUTE_IN_SECONDS, self::HOOK_STEP);
            }
        } finally {
            delete_transient(self::LOCK);
        }
    }

    /** Half of PHP's time limit, at most BUDGET seconds; hosts with a short limit can lower it with a filter. */
    private static function budget(): float
    {
        $limit = (int) ini_get('max_execution_time');
        $default = (float) ($limit > 0 ? max(5, min(self::BUDGET, intdiv($limit, 2))) : self::BUDGET);

        /**
         * Seconds of reading per scheduled request.
         *
         * @param float $default Half of max_execution_time, at most 20.
         */
        return max(0.01, (float) apply_filters('draco_insomnis_guardia_budget', $default));
    }

    private static function lock(): bool
    {
        if (get_transient(self::LOCK) !== false) {
            return false;
        }
        set_transient(self::LOCK, time(), self::LOCK_TTL);

        return true;
    }

    /**
     * @param array<string, mixed> $job a complete inventory
     * @return array<string, mixed> the summary kept as the last scan
     */
    private static function finish(array $job, bool $auto): array
    {
        Store::ensure();
        /** @var array<string, array{fp: string, danger?: bool, quiet?: bool}> $seen */
        $seen = $job['items'];
        /** @var array<string, string> $labels */
        $labels = $job['labels'];
        /** @var array<string, string> $partial */
        $partial = $job['partial'];
        if (!isset($job['plugins'])) {
            $partial[Diff::PLUGIN_FILE] = 'not_checked'; // a job started by an older version
        }
        if (!isset($job['exposure'])) {
            $partial[Diff::EXPOSURE] = 'not_checked';
        }
        if (!isset($job['themes'])) {
            $partial[Diff::THEME_FILE] = 'not_checked'; // docs/adr/0011
        }
        if (!isset($job['page'])) {
            $partial[Diff::PAGE] = 'not_checked';
        }
        if (!isset($seen[Origin::CORE_ID])) {
            $partial[Diff::VERSION] = 'not_checked'; // docs/adr/0024
        }
        $known = Store::known();
        $baseline = $known === [];
        // A list this scan could not complete says nothing about what it did not reach.
        foreach ($known as $id => $_) {
            if (isset($partial[Diff::kindOf($id)]) && !isset($seen[$id])) {
                unset($known[$id]);
            }
        }
        $coreChecked = !isset($partial[Diff::CORE]);
        $pluginsChecked = !isset($partial[Diff::PLUGIN_FILE]);
        // Kinds checked for the first time on a site that already has a baseline: what they find now is
        // their baseline, not news (wordpress.org was out of reach before, or Guardia predates the check).
        $first = [];
        if (!$baseline && $coreChecked && get_option(Store::OPTION_CORE, '') === '') {
            $first[] = Diff::CORE;
        }
        if (!$baseline && $pluginsChecked && get_option(Store::OPTION_PLUGINS, '') === '') {
            $first[] = Diff::PLUGIN_FILE;
        }
        if (!$baseline && get_option(Store::OPTION_DB, '') === '') {
            $first[] = Diff::DB;
        }
        $exposureChecked = !isset($partial[Diff::EXPOSURE]);
        if (!$baseline && $exposureChecked && get_option(Store::OPTION_EXPOSURE, '') === '') {
            $first[] = Diff::EXPOSURE;
        }
        $themesChecked = !isset($partial[Diff::THEME_FILE]);
        if (!$baseline && $themesChecked && get_option(Store::OPTION_THEMES, '') === '') {
            $first[] = Diff::THEME_FILE;
        }
        $pageChecked = !isset($partial[Diff::PAGE]);
        if (!$baseline && $pageChecked && get_option(Store::OPTION_PAGE, '') === '') {
            $first[] = Diff::PAGE;
        }
        $origins = Origins::seen();
        if (!$baseline && !isset($partial[Diff::VERSION], $origins[Diff::VERSION])) {
            $first[] = Diff::VERSION;
        }
        // docs/adr/0011: a theme not on wordpress.org that was updated has all its files changed at once;
        // its new files are its new baseline, not news.
        $versions = [];
        foreach ((array) ($job['themes']['list'] ?? []) as $t) {
            if (in_array($t['slug'], (array) ($job['themes']['unchecked'] ?? []), true)) {
                $versions[(string) $t['slug']] = (string) $t['version'];
            }
        }
        $before = (array) get_option(Store::OPTION_THEME_VERSIONS, []);
        $updated = [];
        foreach ($versions as $slug => $version) {
            if (isset($before[$slug]) && (string) $before[$slug] !== $version) {
                $updated[] = Diff::THEME_FILE . '|' . $slug . '/';
            }
        }
        // docs/adr/0011: the database scan now reads every option and post meta; what it finds the first
        // time on a site with a baseline is part of that baseline.
        $wideFirst = !$baseline && get_option(Store::OPTION_DB_WIDE, '') === '';
        // docs/adr/0012: the switched-off themes read for the first time on a site with a baseline are part
        // of that baseline. The active theme keeps being compared as before.
        $inactive = [];
        if (!$baseline && $themesChecked && get_option(Store::OPTION_THEMES_ALL, '') === '') {
            $inactive = self::inactivePrefixes((array) ($job['themes']['list'] ?? []));
        }
        $coreFirst = $first !== [] || $wideFirst || $inactive !== [];
        $isFirst = static fn (string $id): bool => in_array(Diff::kindOf($id), $first, true)
            || ($wideFirst && Diff::kindOf($id) === Diff::DB && DbClean::isWide(Diff::keyOf($id)))
            || (Diff::kindOf($id) === Diff::THEME_FILE && self::under($id, $inactive));
        $events = $coreFirst ? self::withFirstCheck($known, $seen, $isFirst) : Diff::compare($known, $seen, $baseline);
        $events = self::rebaseUpdated($events, $seen, $updated);
        [$events, $again] = Diff::takenOffAgain($events, $known);
        $restore = !$baseline && Diff::looksLikeRestore($events);
        // docs/adr/0024: the version of each plugin was only noted when it appeared; the first time they are
        // compared, the updates made since then are not news.
        if (!isset($origins[Diff::PLUGIN])) {
            foreach ($events as $i => $e) {
                if ($e['event'] === Diff::CHANGED && Diff::kindOf($e['id']) === Diff::PLUGIN) {
                    $events[$i]['event'] = Diff::BASELINE;
                }
            }
        }
        Changes::settle(3.0);
        $events = Origins::label($events, $known, $seen, $job, $partial);
        $written = Store::apply($events, $seen, $labels, $restore);
        $late = Origins::recheck($events, $written);
        Origins::remember((int) $job['started'], $partial);
        foreach ($again as $hook) {
            wp_unschedule_hook($hook);
        }
        Store::relabel($labels, Diff::CRON);
        $blocked = $baseline || $restore ? [] : AutoBlock::run($events);
        $mailed = Alerts::send(array_merge($events, $late), $labels, $restore);
        $summary = [
            'at' => time(),
            'auto' => $auto,
            'baseline' => $baseline,
            'restore' => $restore,
            'truncated' => (bool) $job['truncated'],
            'items' => count($seen),
            'events' => array_count_values(array_column($events, 'event')),
            'worst' => $restore ? Diff::MEDIUM : self::worst(array_column($events, 'severity')),
            'partial' => $partial,
            'mailed' => $mailed,
            'autoblocked' => $blocked,
            'unchecked' => (array) ($job['plugins']['unchecked'] ?? []),
            'unchecked_themes' => (array) ($job['themes']['unchecked'] ?? []),
        ];
        $review = array_filter($events, static fn (array $e): bool => $e['event'] === Diff::BASELINE && !Origin::raisable(Diff::kindOf($e['id'])));
        if ($baseline || ($coreFirst && $review !== [])) {
            delete_option(Store::OPTION_REVIEWED);
        }
        if ($coreChecked) {
            update_option(Store::OPTION_CORE, (string) $GLOBALS['wp_version'], false);
        }
        if ($pluginsChecked) {
            update_option(Store::OPTION_PLUGINS, gmdate('Y-m-d H:i'), false);
        }
        update_option(Store::OPTION_DB, gmdate('Y-m-d H:i'), false);
        update_option(Store::OPTION_DB_WIDE, gmdate('Y-m-d H:i'), false);
        if ($exposureChecked) {
            update_option(Store::OPTION_EXPOSURE, gmdate('Y-m-d H:i'), false);
        }
        if ($themesChecked) {
            update_option(Store::OPTION_THEMES, gmdate('Y-m-d H:i'), false);
            update_option(Store::OPTION_THEME_VERSIONS, $versions, false);
            TrustedThemes::follow($versions);
            // Only a job that listed every theme (0.3.3 and later) counts as having read them all.
            $all = array_filter((array) ($job['themes']['list'] ?? []), static fn ($t): bool => is_array($t) && array_key_exists('active', $t));
            if ($all !== [] || ($job['themes']['list'] ?? []) === []) {
                update_option(Store::OPTION_THEMES_ALL, gmdate('Y-m-d H:i'), false);
            }
        }
        if ($pageChecked) {
            update_option(Store::OPTION_PAGE, gmdate('Y-m-d H:i'), false);
        }
        update_option(Store::OPTION_LAST, $summary, false);
        Changes::prune();
        PostureFacts::remember(); // docs/adr/0006: the score after this scan, for the trend

        return $summary;
    }

    /**
     * Some kinds were never checked before (core files, plugin files: wordpress.org was out of reach, or
     * Guardia predates the check), or a theme not on wordpress.org was updated: what they find now is
     * their baseline, not news.
     *
     * @param array<string, array{state: string, fp: string, back: int}> $known
     * @param array<string, array{fp: string, danger?: bool, quiet?: bool}>             $seen
     * @param callable(string): bool $isFirst which items take a new baseline
     * @return list<array{id: string, event: string, state: string, back: int, severity: string, fp: string}>
     */
    private static function withFirstCheck(array $known, array $seen, callable $isFirst): array
    {
        $pick = static fn (array $a, bool $first): array => array_filter($a, static fn (string $id): bool => $isFirst($id) === $first, ARRAY_FILTER_USE_KEY);

        return array_merge(Diff::compare($pick($known, false), $pick($seen, false), false), Diff::compare($pick($known, true), $pick($seen, true), true));
    }

    /**
     * The files of an updated theme not on wordpress.org (docs/adr/0011): what changed or is new in them
     * is their new baseline, recorded but not alerted, unless it holds dangerous calls.
     *
     * @param list<array{id: string, event: string, state: string, back: int, severity: string, fp: string}> $events
     * @param array<string, array{fp: string, danger?: bool, quiet?: bool}> $seen
     * @param list<string> $prefixes «theme_file|<slug>/» of each updated theme
     * @return list<array{id: string, event: string, state: string, back: int, severity: string, fp: string}>
     */
    public static function rebaseUpdated(array $events, array $seen, array $prefixes): array
    {
        if ($prefixes === []) {
            return $events;
        }
        foreach ($events as $i => $e) {
            if (!in_array($e['event'], [Diff::CHANGED, Diff::NEW], true)) {
                continue;
            }
            foreach ($prefixes as $prefix) {
                if (str_starts_with($e['id'], $prefix)) {
                    $events[$i]['event'] = Diff::BASELINE;
                    $events[$i]['severity'] = !empty($seen[$e['id']]['danger']) ? Diff::HIGH : Diff::INFO;
                    break;
                }
            }
        }

        return $events;
    }

    /**
     * «theme_file|<slug>/» of each switched-off theme in a scan's list (docs/adr/0012).
     *
     * @param list<mixed> $list
     * @return list<string>
     */
    public static function inactivePrefixes(array $list): array
    {
        $out = [];
        foreach ($list as $t) {
            if (is_array($t) && array_key_exists('active', $t) && !$t['active'] && (string) ($t['slug'] ?? '') !== '') {
                $out[] = Diff::THEME_FILE . '|' . (string) $t['slug'] . '/';
            }
        }

        return $out;
    }

    /** @param list<string> $prefixes */
    private static function under(string $id, array $prefixes): bool
    {
        foreach ($prefixes as $p) {
            if (str_starts_with($id, $p)) {
                return true;
            }
        }

        return false;
    }

    /** @param list<string> $severities */
    public static function worst(array $severities): string
    {
        $order = [Diff::INFO => 0, Diff::MEDIUM => 1, Diff::HIGH => 2, Diff::CRITICAL_LEVEL => 3];
        $worst = Diff::INFO;
        foreach ($severities as $s) {
            if (($order[$s] ?? 0) > $order[$worst]) {
                $worst = $s;
            }
        }

        return $worst;
    }

    /** @return array<string, mixed>|null */
    public static function last(): ?array
    {
        $last = get_option(Store::OPTION_LAST, null);

        return is_array($last) && isset($last['at']) ? $last : null;
    }
}
