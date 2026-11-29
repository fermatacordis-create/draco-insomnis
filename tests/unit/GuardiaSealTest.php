<?php
declare(strict_types=1);

namespace Tests\Unit;

use DracoInsomnis\Guardia\Approval as A;
use DracoInsomnis\Guardia\Remediation as R;
use DracoInsomnis\Guardia\Seal;
use PHPUnit\Framework\TestCase;

/** The sealed record and the second administrator (docs/adr/0004). */
final class GuardiaSealTest extends TestCase
{
    /** @return list<array<string, mixed>> */
    private static function chain(int $n, int $unsealedFirst = 0): array
    {
        $rows = [];
        $prev = '';
        for ($i = 1; $i <= $n; $i++) {
            $r = ['id' => $i, 'item_id' => 10 + $i, 'event' => $i % 2 ? 'new' : 'quarantine', 'severity' => 'high', 'back_count' => 0, 'observed_at' => '2026-11-29 10:00:0' . ($i % 10), 'details' => 'x' . $i];
            if ($i <= $unsealedFirst) {
                $r['seal'] = '';
            } else {
                $r['seal'] = Seal::next($prev, $r);
                $prev = $r['seal'];
            }
            $rows[] = $r;
        }

        return $rows;
    }

    public function test_an_untouched_record_is_intact(): void
    {
        $rows = self::chain(6, 2);
        $v = Seal::verify($rows, (string) $rows[5]['seal']);
        $this->assertSame(['sealed' => 4, 'unsealed' => 2, 'broken' => 0, 'last' => $rows[5]['seal'], 'head_ok' => true], $v);
        $this->assertSame(['sealed' => 0, 'unsealed' => 0, 'broken' => 0, 'last' => '', 'head_ok' => true], Seal::verify([], ''));
    }

    public function test_an_edited_row_breaks_the_chain_there(): void
    {
        $rows = self::chain(5);
        $rows[2]['details'] = 'nothing happened';
        $v = Seal::verify($rows, (string) $rows[4]['seal']);
        $this->assertSame(3, $v['broken']);
    }

    public function test_a_deleted_row_breaks_the_chain_at_the_next_one(): void
    {
        $rows = self::chain(5);
        unset($rows[1]);
        $this->assertSame(3, Seal::verify($rows, (string) $rows[4]['seal'])['broken']);
        $rows = self::chain(5);
        array_shift($rows);
        $this->assertSame(2, Seal::verify($rows, (string) $rows[3]['seal'])['broken'], 'the first row too');
    }

    public function test_deleting_the_last_rows_shows_in_the_stored_head(): void
    {
        $rows = self::chain(5);
        $head = (string) $rows[4]['seal'];
        array_pop($rows);
        $v = Seal::verify($rows, $head);
        $this->assertSame(0, $v['broken']);
        $this->assertFalse($v['head_ok']);
    }

    public function test_a_blanked_seal_after_sealing_started_is_a_break(): void
    {
        $rows = self::chain(4);
        $rows[2]['seal'] = '';
        $this->assertSame(3, Seal::verify($rows, (string) $rows[3]['seal'])['broken']);
        $this->assertSame(16, strlen(Seal::short((string) $rows[0]['seal'])));
    }

    public function test_which_actions_wait_for_another_administrator(): void
    {
        $this->assertTrue(A::needed(true, 2, R::DELETE));
        $this->assertTrue(A::needed(true, 3, R::REVOKE_ADMIN));
        $this->assertTrue(A::needed(true, 2, A::SWITCH_OFF));
        $this->assertFalse(A::needed(true, 2, R::QUARANTINE), 'what can be undone does not wait');
        $this->assertFalse(A::needed(false, 5, R::DELETE), 'off by default');
        $this->assertFalse(A::needed(true, 1, R::DELETE), 'with one administrator left there is nobody to ask');
        $this->assertFalse(A::canSwitchOn(1));
        $this->assertTrue(A::canSwitchOn(2));
    }

    public function test_a_request_is_approved_by_someone_else_within_a_day(): void
    {
        $now = 1_800_000_000;
        [$req, $res] = A::open([], 'r1', R::DELETE, '5-abc', 7, $now, 'x.php');
        $this->assertSame(A::OK, $res);
        [$req, $res] = A::open($req, 'r2', R::DELETE, '5-abc', 8, $now + 5);
        $this->assertSame(A::DUPLICATE, $res, 'one open request per action and subject');
        $this->assertSame(A::OWN, A::approve($req, 'r1', 7, $now + 10)[1], 'not by the one who asked');
        [$left, $res, $r] = A::approve($req, 'r1', 8, $now + 10);
        $this->assertSame(A::OK, $res);
        $this->assertSame(7, $r['by']);
        $this->assertSame([], $left);
        $this->assertSame(A::GONE, A::approve($req, 'r1', 8, $now + A::TTL)[1], 'a day later it is gone');
        $this->assertSame([], A::withdraw($req, 'r1', $now + 1));
        $this->assertSame([], A::prune(['x' => 'not a request', 'y' => ['action' => 'delete']], $now));
    }
}
