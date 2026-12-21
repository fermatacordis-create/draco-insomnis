<?php

declare(strict_types=1);

namespace Tests\Unit;

use DracoInsomnis\Guardia\Digest;
use DracoInsomnis\Guardia\Seal;
use PHPUnit\Framework\TestCase;

/** The digest of a plugin's or theme's code (docs/adr/0024). */
final class GuardiaDigestTest extends TestCase
{
    private string $dir;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/draco-digest-' . bin2hex(random_bytes(6));
        mkdir($this->dir . '/a/inc', 0755, true);
        file_put_contents($this->dir . '/a/a.php', '<?php // a');
        file_put_contents($this->dir . '/a/inc/b.js', 'b');
        file_put_contents($this->dir . '/a/readme.txt', 'text');
    }

    protected function tearDown(): void
    {
        self::remove($this->dir);
    }

    private static function remove(string $path): void
    {
        if (is_link($path) || is_file($path)) {
            unlink($path);

            return;
        }
        foreach (array_diff((array) scandir($path), ['.', '..']) as $n) {
            self::remove($path . '/' . $n);
        }
        rmdir($path);
    }

    private function digest(string $path = '/a'): string
    {
        $d = Digest::of($this->dir . $path, microtime(true) + 10);
        $this->assertNotNull($d);
        $this->assertTrue($d['complete']);

        return $d['digest'];
    }

    public function test_the_same_code_gives_the_same_digest_anywhere(): void
    {
        $was = $this->digest();
        rename($this->dir . '/a', $this->dir . '/b');
        $this->assertSame($was, $this->digest('/b'));
        file_put_contents($this->dir . '/b/readme.txt', 'other text');
        $this->assertSame($was, $this->digest('/b'), 'only code counts');
        $this->assertSame(2, Digest::of($this->dir . '/b', microtime(true) + 10)['files'] ?? null);
        $this->assertSame(Digest::sum(['x' => '1', 'y' => '2']), Digest::sum(['y' => '2', 'x' => '1']), 'in any order');
    }

    public function test_a_changed_new_moved_or_missing_file_gives_another(): void
    {
        $seen = [$this->digest()];
        file_put_contents($this->dir . '/a/a.php', '<?php // A');
        $seen[] = $this->digest();
        file_put_contents($this->dir . '/a/inc/.htaccess', 'x');
        $seen[] = $this->digest();
        rename($this->dir . '/a/inc/b.js', $this->dir . '/a/b.js');
        $seen[] = $this->digest();
        unlink($this->dir . '/a/b.js');
        $seen[] = $this->digest();
        $this->assertCount(5, array_unique($seen));
    }

    public function test_a_linked_folder_is_told_apart_and_not_followed(): void
    {
        $was = $this->digest();
        symlink($this->dir . '/a', $this->dir . '/a/loop');
        $one = $this->digest();
        unlink($this->dir . '/a/loop');
        symlink($this->dir . '/a/inc', $this->dir . '/a/loop');
        $this->assertCount(3, array_unique([$was, $one, $this->digest()]));
    }

    public function test_out_of_time_or_unreadable_is_not_a_digest(): void
    {
        $this->assertNull(Digest::of($this->dir . '/a', microtime(true) - 1));
        $this->assertFalse(Digest::of($this->dir . '/nothing', microtime(true) + 10)['complete'] ?? null);
    }

    public function test_every_fact_of_a_change_is_sealed(): void
    {
        $row = array_fill_keys(Seal::CHANGE_FIELDS, '1');
        $seal = Seal::next('', $row, Seal::CHANGE_FIELDS);
        foreach (Seal::CHANGE_FIELDS as $f) {
            $this->assertNotSame($seal, Seal::next('', [$f => '2'] + $row, Seal::CHANGE_FIELDS), $f);
        }
    }
}
