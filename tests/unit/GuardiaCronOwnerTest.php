<?php
declare(strict_types=1);

namespace Tests\Unit;

use DracoInsomnis\Guardia\CronOwner;
use DracoInsomnis\Guardia\Diff;
use DracoInsomnis\Guardia\Remediation;
use PHPUnit\Framework\TestCase;

/** Scheduled tasks without code (5-dic-2026): whose they are, and what happens when one comes back. */
final class GuardiaCronOwnerTest extends TestCase
{
    /** A site like sant-francesc.eu and notoriusvision.com: what is installed and what is on. */
    private const PLUGINS = [
        'seo-by-rank-math' => ['name' => 'Rank Math SEO', 'active' => true],
        'litespeed-cache' => ['name' => 'LiteSpeed Cache', 'active' => true],
        'the-events-calendar' => ['name' => 'The Events Calendar', 'active' => true],
        'events-calendar-pro' => ['name' => 'The Events Calendar PRO', 'active' => true],
        'monarch' => ['name' => 'Monarch Plugin', 'active' => true],
        'woocommerce' => ['name' => 'WooCommerce', 'active' => false],
        'paid-memberships-pro' => ['name' => 'Paid Memberships Pro', 'active' => false],
        'loginpress' => ['name' => 'LoginPress', 'active' => false],
    ];
    private const THEMES = [
        'Divi' => ['name' => 'Divi', 'active' => false],
        'hostinger-ai-theme' => ['name' => 'Hostinger AI', 'active' => true],
    ];

    /** @return array<string, array{0: string, 1: string, 2: string}> hook, status, name */
    public static function hooks(): array
    {
        return [
            // Active plugins that add the handler only when they need it: the task has code.
            'rank math' => ['rank_math/redirection/clean_trashed', CronOwner::ACTIVE, 'Rank Math SEO'],
            'litespeed' => ['litespeed_task_ucss', CronOwner::ACTIVE, 'LiteSpeed Cache'],
            'events calendar' => ['tribe-recurrence-cron', CronOwner::ACTIVE, 'The Events Calendar'],
            'elegant themes plugin' => ['et_core_page_resource_auto_clear', CronOwner::ACTIVE, 'Monarch Plugin'],
            'update checker of the active theme' => ['puc_cron_check_updates_theme-hostinger-ai-theme', CronOwner::ACTIVE, 'Hostinger AI'],
            // Installed, switched off.
            'woocommerce off' => ['woocommerce_cleanup_logs', CronOwner::INACTIVE, 'WooCommerce'],
            'wc admin off' => ['wc_admin_daily', CronOwner::INACTIVE, 'WooCommerce'],
            'loginpress tracker' => ['wpb_data_sync_loginpress', CronOwner::INACTIVE, 'LoginPress'],
            // Deleted plugins.
            'updraftplus' => ['updraft_backup', CronOwner::ABSENT, 'UpdraftPlus'],
            'updraftplus temporary files' => ['updraftplus_clean_temporary_files', CronOwner::ABSENT, 'UpdraftPlus'],
            'wpmu dev logger' => ['wdev_logger_clear_logs', CronOwner::ABSENT, 'WPMU DEV'],
            'hummingbird' => ['wphb_minify_clear_files', CronOwner::ABSENT, 'Hummingbird'],
            'all-in-one security' => ['aiowps_daily_cron_event', CronOwner::ABSENT, 'All-In-One Security'],
            'wpml' => ['wpml-tm-check-overdue-jobs-event', CronOwner::ABSENT, 'WPML'],
            'update checker of a deleted plugin' => ['puc_cron_check_updates-divi-booster', CronOwner::ABSENT, 'divi-booster'],
            'freemius of a deleted plugin' => ['fs_data_sync_the-events-calendar-filterbar', CronOwner::ABSENT, 'the-events-calendar-filterbar'],
            // Nobody says.
            'unknown' => ['notorius_weekly_optimization', CronOwner::UNKNOWN, ''],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('hooks')]
    public function test_the_owner_of_a_task(string $hook, string $status, string $name): void
    {
        $this->assertSame(['name' => $name, 'status' => $status], CronOwner::find($hook, self::PLUGINS, self::THEMES));
    }

    public function test_a_hook_named_after_an_installed_plugin_folder(): void
    {
        $plugins = ['readabler' => ['name' => 'Readabler', 'active' => false], 'simple-history' => ['name' => 'Simple History', 'active' => true]];
        $this->assertSame(['name' => 'Readabler', 'status' => CronOwner::INACTIVE], CronOwner::find('readabler_cron_hook', $plugins, []));
        // «simple» is too common a word to say whose a hook is.
        $this->assertSame(CronOwner::UNKNOWN, CronOwner::find('simple_cleanup', $plugins, [])['status']);
        $this->assertSame(CronOwner::ACTIVE, CronOwner::find('simple_history/purge', $plugins, [])['status']);
    }

    public function test_a_task_without_code_that_comes_back_is_only_a_note(): void
    {
        $known = ['cron|updraft_backup' => ['state' => Diff::MISSING, 'fp' => '', 'back' => 2]];
        $events = Diff::compare($known, ['cron|updraft_backup' => ['fp' => '']], false);
        $this->assertSame(Diff::BACK, $events[0]['event']);
        $this->assertSame(Diff::INFO, $events[0]['severity']);
        // Other kinds still climb with every return.
        $events = Diff::compare(['upload_php|a.php' => ['state' => Diff::MISSING, 'fp' => 'x', 'back' => 2]], ['upload_php|a.php' => ['fp' => 'x']], false);
        $this->assertSame(Diff::CRITICAL_LEVEL, $events[0]['severity']);
    }

    public function test_a_task_the_owner_took_off_is_taken_off_again(): void
    {
        $known = [
            'cron|updraftplus_clean_temporary_files' => ['state' => Diff::MISSING, 'fp' => '', 'back' => 0, 'rem' => Remediation::UNSCHEDULED],
            'cron|wdev_logger_clear_logs' => ['state' => Diff::MISSING, 'fp' => '', 'back' => 0, 'rem' => Remediation::NONE],
        ];
        $seen = ['cron|updraftplus_clean_temporary_files' => ['fp' => ''], 'cron|wdev_logger_clear_logs' => ['fp' => '']];
        [$events, $again] = Diff::takenOffAgain(Diff::compare($known, $seen, false), $known);
        $this->assertSame(['updraftplus_clean_temporary_files'], $again);
        $byId = array_column($events, null, 'id');
        $this->assertSame(Remediation::UNSCHEDULE, $byId['cron|updraftplus_clean_temporary_files']['event']);
        $this->assertSame(Diff::MISSING, $byId['cron|updraftplus_clean_temporary_files']['state']);
        $this->assertSame(Diff::INFO, $byId['cron|updraftplus_clean_temporary_files']['severity']);
        // Removed by someone else, not by Draco: it is reported as back, as a note.
        $this->assertSame(Diff::BACK, $byId['cron|wdev_logger_clear_logs']['event']);
    }
}
