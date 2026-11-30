<?php
declare(strict_types=1);

namespace Tests\Unit;

use DracoInsomnis\Guardia\Diff;
use DracoInsomnis\Guardia\Exposure as E;
use DracoInsomnis\Guardia\Posture as P;
use DracoInsomnis\Guardia\Remediation as R;
use PHPUnit\Framework\TestCase;

/** The security posture score (docs/adr/0006). */
final class GuardiaPostureTest extends TestCase
{
    private const CLEAN = ['mfa' => true, 'no_codes' => 0, 'new_admins' => 0, 'findings' => ['critical' => 0, 'high' => 0, 'medium' => 0], 'exposure' => [], 'php_eol' => false, 'core_update' => false, 'vuln_critical' => 0, 'https' => true];

    public function test_a_site_with_nothing_wrong_is_100_a_plus(): void
    {
        $s = P::score(self::CLEAN);
        $this->assertSame(100, $s['score']);
        $this->assertSame('A+', $s['grade']);
        $this->assertSame('low', $s['risk']);
        $this->assertSame([], $s['causes']);
        $this->assertSame([], $s['unchecked']);
    }

    public function test_each_fact_takes_its_points_and_causes_come_largest_first(): void
    {
        $s = P::score(['mfa' => false, 'php_eol' => true, 'exposure' => [E::LISTING, E::VERSION]] + self::CLEAN);
        $this->assertSame(100 - 15 - 20 - 10 - 5, $s['score']);
        $this->assertSame([P::PHP_EOL, P::MFA_OFF, E::LISTING, E::VERSION], array_column($s['causes'], 'key'));
        $this->assertSame('D', $s['grade'], '50 is a D');
    }

    public function test_ceilings_hold_and_the_score_never_goes_below_zero(): void
    {
        $s = P::score(['new_admins' => 5, 'findings' => ['critical' => 9, 'high' => 9, 'medium' => 9], 'vuln_critical' => 9] + self::CLEAN);
        $points = array_column($s['causes'], 'points', 'key');
        $this->assertSame(20, $points[P::NEW_ADMINS]);
        $this->assertSame(36, $points[P::CRITICAL]);
        $this->assertSame(20, $points[P::HIGH]);
        $this->assertSame(10, $points[P::MEDIUM]);
        $this->assertSame(45, $points[P::VULN_CRITICAL]);
        $this->assertSame(9, array_column($s['causes'], 'count', 'key')[P::CRITICAL]);
        $all = P::score(['mfa' => false, 'new_admins' => 2, 'findings' => ['critical' => 3, 'high' => 4, 'medium' => 5], 'exposure' => [E::ENV, E::GIT, P::SECRET_COPY, E::BACKUP, E::LISTING, E::USERS, E::VERSION], 'php_eol' => true, 'core_update' => true, 'vuln_critical' => 3, 'https' => false] + self::CLEAN);
        $this->assertSame(0, $all['score']);
        $this->assertSame('F', $all['grade']);
        $this->assertSame('critical', $all['risk']);
    }

    public function test_an_open_critical_problem_caps_the_grade_at_d(): void
    {
        foreach ([['findings' => ['critical' => 1]], ['exposure' => [E::ENV]], ['exposure' => [E::GIT]], ['exposure' => [P::SECRET_COPY]], ['vuln_critical' => 1]] as $f) {
            $s = P::score($f + self::CLEAN);
            $this->assertLessThanOrEqual(P::CAP, $s['score'], json_encode($f));
            $this->assertSame('D', $s['grade'], json_encode($f));
            $this->assertTrue($s['capped'], json_encode($f));
        }
        $this->assertFalse(P::score(['exposure' => [E::LISTING]] + self::CLEAN)['capped']);
        // A plugin ZIP or a log archive that can be downloaded is not a copy of the site's secrets.
        $other = P::score(['exposure' => [E::BACKUP]] + self::CLEAN);
        $this->assertSame(90, $other['score']);
        $this->assertSame('A', $other['grade']);
    }

    public function test_what_could_not_be_checked_is_listed_and_changes_nothing(): void
    {
        $s = P::score(['findings' => null, 'exposure' => null, 'core_update' => null, 'vuln_critical' => null] + self::CLEAN);
        $this->assertSame(100, $s['score']);
        $this->assertSame('', $s['grade'], 'without Guardia\'s baseline there is no grade');
        $this->assertSame('unknown', $s['risk']);
        $this->assertSame('A+', P::score(['exposure' => null] + self::CLEAN)['grade'], 'other things unchecked still give a grade');
        $this->assertSame([P::UNCHECKED_GUARDIA, P::UNCHECKED_EXPOSURE, P::UNCHECKED_CORE, P::UNCHECKED_VULNS], $s['unchecked']);
    }

    public function test_readme_and_versions_count_once(): void
    {
        $s = P::score(['exposure' => [E::VERSION, E::README]] + self::CLEAN);
        $this->assertSame(95, $s['score']);
        $this->assertCount(1, $s['causes']);
    }

    public function test_grades_and_history(): void
    {
        $this->assertSame(['A+', 'A', 'B', 'C', 'D', 'F'], [P::grade(95), P::grade(90), P::grade(80), P::grade(65), P::grade(50), P::grade(49)]);
        $h = [];
        for ($i = 1; $i <= 14; $i++) {
            $h = P::remember($h, $i, 50 + $i);
        }
        $this->assertCount(12, $h);
        $this->assertSame(3, $h[0]['at']);
        $this->assertSame(64, $h[11]['score']);
    }

    public function test_expected_findings(): void
    {
        $this->assertSame([R::ACCEPT], R::acceptance(Diff::UPLOAD_PHP, 'h', Diff::PRESENT, R::NONE));
        $this->assertSame([R::UNACCEPT], R::acceptance(Diff::ADMIN, 'h', Diff::PRESENT, R::ACCEPTED));
        $this->assertSame([], R::acceptance(Diff::EXPOSURE, E::fingerprint(E::ENV, 'a'), Diff::PRESENT, R::NONE), 'an exposure has «Fix»');
        $this->assertSame([], R::acceptance(Diff::UPLOAD_PHP, 'h', Diff::MISSING, R::NONE), 'gone: nothing to accept');
        $this->assertSame([], R::acceptance(Diff::UPLOAD_PHP, 'h', Diff::PRESENT, R::BLOCKED), 'already handled');
        $this->assertSame([], R::acceptance(Diff::CRITICAL, 'h', Diff::PRESENT, R::NONE), 'configuration files have no actions at all');
        $this->assertSame([], R::allowed(Diff::UPLOAD_PHP, 'h', Diff::PRESENT, R::ACCEPTED), 'accepted: the other actions wait for «No longer expected»');
        $this->assertSame(R::ACCEPTED, R::after(R::NONE, R::ACCEPT));
        $this->assertSame(R::NONE, R::afterScan(R::ACCEPTED, Diff::CHANGED), 'it changed: a finding again');
        $this->assertSame(R::NONE, R::afterScan(R::ACCEPTED, Diff::BACK));
        $this->assertSame(R::QUARANTINED, R::afterScan(R::QUARANTINED, Diff::CHANGED), 'other remediations are kept on a change');
    }
}
