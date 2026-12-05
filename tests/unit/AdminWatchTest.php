<?php

declare(strict_types=1);

namespace Tests\Unit;

use DracoInsomnis\Core\AdminWatch;
use PHPUnit\Framework\TestCase;

final class AdminWatchTest extends TestCase
{
    public function test_first_check_only_keeps_the_list(): void
    {
        $this->assertSame([], AdminWatch::added(null, [1, 5]));
        $this->assertSame([], AdminWatch::added('garbage', [1, 5]), 'an unknown string counts as nothing kept');
        $this->assertSame('v1:1,5', AdminWatch::encode([5, '1', 5, 0, -3]));
    }

    public function test_new_ids_are_news_and_removed_ones_are_not(): void
    {
        $kept = AdminWatch::encode([1, 5]);
        $this->assertSame([7], AdminWatch::added($kept, [1, 5, 7]));
        $this->assertSame([], AdminWatch::added($kept, [1]), 'an administrator taken away is no news');
        $this->assertSame([3, 9], AdminWatch::added($kept, ['9', 1, 3]));
        $this->assertSame([2], AdminWatch::added(AdminWatch::encode([]), [2]), 'an empty list kept is still a list');
    }

    public function test_changed_and_round_trip(): void
    {
        $kept = AdminWatch::encode([3, 1]);
        $this->assertSame([1, 3], AdminWatch::decode($kept));
        $this->assertFalse(AdminWatch::changed($kept, [1, 3]));
        $this->assertTrue(AdminWatch::changed($kept, [1]));
        $this->assertTrue(AdminWatch::changed(null, []));
        $this->assertSame([], AdminWatch::decode('v1:'));
    }

    public function test_who_did_it(): void
    {
        $this->assertSame('timer', AdminWatch::by('maria', false, true), 'the timer never blames whoever is logged in');
        $this->assertSame('user', AdminWatch::by('maria', false, false));
        $this->assertSame('cli', AdminWatch::by('', true, false));
        $this->assertSame('nobody', AdminWatch::by('', false, false));
    }

    public function test_chunks_fit_short_stores(): void
    {
        $kept = AdminWatch::encode(range(10000, 10100));
        $parts = AdminWatch::chunks($kept);
        $this->assertGreaterThan(1, count($parts));
        foreach ($parts as $p) {
            $this->assertLessThanOrEqual(250, strlen($p));
        }
        $this->assertSame($kept, implode('', $parts));
        $this->assertSame([''], AdminWatch::chunks(''));
    }
}
