<?php
declare(strict_types=1);

namespace Tests\Unit;

use DracoInsomnis\Guardia\Diff;
use DracoInsomnis\Guardia\Remediation as R;
use PHPUnit\Framework\TestCase;

/** Guardia P2 (docs/adr/0002): which actions each finding offers, and where each one leaves it. */
final class GuardiaRemediationTest extends TestCase
{
    public function test_a_php_file_in_uploads_can_be_blocked_or_quarantined(): void
    {
        $this->assertSame([R::BLOCK, R::QUARANTINE], R::allowed(Diff::UPLOAD_PHP, 'h', Diff::PRESENT, R::NONE));
        $this->assertSame([R::UNBLOCK, R::QUARANTINE], R::allowed(Diff::UPLOAD_PHP, 'h', Diff::PRESENT, R::BLOCKED));
        $this->assertSame([R::RESTORE, R::DELETE], R::allowed(Diff::UPLOAD_PHP, 'h', Diff::MISSING, R::QUARANTINED));
        $this->assertSame([], R::allowed(Diff::UPLOAD_PHP, 'h', Diff::MISSING, R::DELETED));
    }

    public function test_core_files_depend_on_what_was_found(): void
    {
        $this->assertSame([R::BLOCK, R::QUARANTINE], R::allowed(Diff::CORE, 'extra', Diff::PRESENT, R::NONE), 'a PHP file that is not part of WordPress');
        $this->assertSame([R::REPLACE_CORE], R::allowed(Diff::CORE, 'modified:abc', Diff::PRESENT, R::NONE), 'a modified core file is replaced, not blocked');
        $this->assertSame([R::RESTORE, R::DELETE], R::allowed(Diff::CORE, 'modified:abc', Diff::MISSING, R::QUARANTINED));
    }

    public function test_files_php_loads_by_itself_can_only_be_quarantined(): void
    {
        foreach ([Diff::MU_PLUGIN, Diff::DROPIN] as $kind) {
            $this->assertSame([R::QUARANTINE], R::allowed($kind, 'h', Diff::PRESENT, R::NONE), $kind . ': a block would not stop it');
        }
    }

    public function test_configuration_files_and_the_site_address_are_not_touched(): void
    {
        $this->assertSame([], R::allowed(Diff::CRITICAL, 'h', Diff::PRESENT, R::NONE));
        $this->assertSame([], R::allowed(Diff::DB, 'address:h', Diff::PRESENT, R::NONE), 'siteurl and home are reported only');
    }

    public function test_accounts_plugins_and_tasks_are_switched_off_and_on_again(): void
    {
        // docs/adr/0004
        $this->assertSame([R::REVOKE_ADMIN], R::allowed(Diff::ADMIN, 'h', Diff::PRESENT, R::NONE));
        $this->assertSame([R::RESTORE_ADMIN], R::allowed(Diff::ADMIN, 'h', Diff::MISSING, R::REVOKED));
        $this->assertSame([R::DEACTIVATE_PLUGIN], R::allowed(Diff::PLUGIN, '1.0', Diff::PRESENT, R::NONE));
        $this->assertSame([R::ACTIVATE_PLUGIN], R::allowed(Diff::PLUGIN, '1.0', Diff::MISSING, R::DEACTIVATED));
        $this->assertSame([R::UNSCHEDULE], R::allowed(Diff::CRON, '', Diff::PRESENT, R::NONE));
        $this->assertSame([R::RESCHEDULE], R::allowed(Diff::CRON, '', Diff::MISSING, R::UNSCHEDULED));
        $this->assertSame([], R::allowed(Diff::ADMIN, 'h', Diff::MISSING, R::NONE), 'an administrator deleted by someone: nothing to do');
        $this->assertSame([], R::allowed(Diff::ADMIN, 'h', Diff::MISSING, R::QUARANTINED), 'remediations of other families do not leak');
    }

    public function test_plugin_files_and_database_values(): void
    {
        $this->assertSame([R::REPLACE_PLUGIN], R::allowed(Diff::PLUGIN_FILE, 'modified:abc', Diff::PRESENT, R::NONE));
        $this->assertSame([R::BLOCK, R::QUARANTINE], R::allowed(Diff::PLUGIN_FILE, 'extra', Diff::PRESENT, R::NONE));
        $this->assertSame([R::RESTORE, R::DELETE], R::allowed(Diff::PLUGIN_FILE, 'modified:abc', Diff::MISSING, R::QUARANTINED));
        $this->assertSame([R::CLEAN_DB], R::allowed(Diff::DB, 'abc', Diff::PRESENT, R::NONE));
        $this->assertSame([R::RESTORE, R::DELETE], R::allowed(Diff::DB, 'abc', Diff::MISSING, R::QUARANTINED));
        $this->assertSame([], R::allowed(Diff::DB, 'abc', Diff::MISSING, R::BLOCKED), 'a database value is never blocked');
        foreach ([R::QUARANTINE, R::REPLACE_CORE, R::REPLACE_PLUGIN, R::CLEAN_DB] as $a) {
            $this->assertTrue(R::keepsCopy($a), $a);
        }
        $this->assertFalse(R::keepsCopy(R::REVOKE_ADMIN));
    }

    public function test_what_draco_switched_off_and_comes_back_by_other_means_is_a_new_finding(): void
    {
        foreach ([[R::REVOKE_ADMIN, R::REVOKED], [R::DEACTIVATE_PLUGIN, R::DEACTIVATED], [R::UNSCHEDULE, R::UNSCHEDULED], [R::CLEAN_DB, R::QUARANTINED]] as [$action, $to]) {
            $this->assertSame(Diff::MISSING, R::stateAfter(Diff::PRESENT, $action), $action);
            $this->assertSame($to, R::after(R::NONE, $action));
            $this->assertSame(R::NONE, R::afterScan($to, Diff::BACK), $action . ': promoted, switched on or scheduled again by someone');
        }
        foreach ([R::RESTORE_ADMIN, R::ACTIVATE_PLUGIN, R::RESCHEDULE] as $action) {
            $this->assertSame(Diff::PRESENT, R::stateAfter(Diff::MISSING, $action), $action);
        }
        $this->assertNull(R::after(R::REVOKED, R::REVOKE_ADMIN), 'twice');
        $this->assertNull(R::after(R::NONE, R::RESTORE_ADMIN));
    }

    public function test_a_blocked_file_that_disappeared_can_still_be_unblocked(): void
    {
        $this->assertSame([R::UNBLOCK], R::allowed(Diff::UPLOAD_PHP, 'h', Diff::MISSING, R::BLOCKED));
        $this->assertSame([], R::allowed(Diff::UPLOAD_PHP, 'h', Diff::MISSING, R::NONE), 'gone on its own: nothing to do');
    }

    public function test_moves(): void
    {
        $this->assertSame(R::BLOCKED, R::after(R::NONE, R::BLOCK));
        $this->assertSame(R::QUARANTINED, R::after(R::BLOCKED, R::QUARANTINE));
        $this->assertSame(R::NONE, R::after(R::QUARANTINED, R::RESTORE));
        $this->assertSame(R::DELETED, R::after(R::QUARANTINED, R::DELETE));
        $this->assertNull(R::after(R::NONE, R::DELETE), 'never delete straight away');
        $this->assertNull(R::after(R::BLOCKED, R::DELETE));
        $this->assertNull(R::after(R::QUARANTINED, R::QUARANTINE), 'twice');
        $this->assertNull(R::after(R::DELETED, R::RESTORE));
        $this->assertNull(R::after(R::NONE, 'purge'));
        $this->assertSame(R::BLOCKED, R::after('', R::BLOCK), 'an empty value is none');
    }

    public function test_taking_a_file_away_records_it_as_missing_so_a_return_is_a_reappearance(): void
    {
        $this->assertSame(Diff::MISSING, R::stateAfter(Diff::PRESENT, R::QUARANTINE));
        $this->assertSame(Diff::MISSING, R::stateAfter(Diff::PRESENT, R::REPLACE_CORE));
        $this->assertSame(Diff::PRESENT, R::stateAfter(Diff::MISSING, R::RESTORE));
        $this->assertSame(Diff::PRESENT, R::stateAfter(Diff::PRESENT, R::BLOCK));

        // The file shows up again after quarantine: Diff calls it a return…
        $out = Diff::compare(['upload_php|x.php' => ['state' => Diff::MISSING, 'fp' => 'h', 'back' => 0]], ['upload_php|x.php' => ['fp' => 'h']], false);
        $this->assertSame(Diff::BACK, $out[0]['event']);
        // …and the new copy can be acted on again, while a block stays where it is.
        $this->assertSame(R::NONE, R::afterScan(R::QUARANTINED, Diff::BACK));
        $this->assertSame(R::NONE, R::afterScan(R::DELETED, Diff::BACK));
        $this->assertSame(R::BLOCKED, R::afterScan(R::BLOCKED, Diff::BACK));
        $this->assertSame(R::QUARANTINED, R::afterScan(R::QUARANTINED, Diff::CHANGED));
    }

    public function test_log_events(): void
    {
        $this->assertSame('guardia:quarantine', R::logEvent(R::QUARANTINE));
        $this->assertTrue(R::isAction(R::REPLACE_CORE));
        $this->assertFalse(R::isAction(Diff::BACK));
        $this->assertNotSame(Diff::RESTORE, R::RESTORE, 'a restored backup and a file back from quarantine are different events');
        // Store's SQL lists the actions by name: keep it in step.
        $sql = (string) file_get_contents(dirname(__DIR__, 2) . '/src/Guardia/Store.php');
        $this->assertSame(2, substr_count($sql, "'" . implode("', '", R::ACTIONS) . "'"));
        foreach (R::ACTIONS as $a) {
            $this->assertLessThanOrEqual(12, strlen($a), 'fits the observations event column');
        }
    }
}
