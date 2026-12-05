<?php
declare(strict_types=1);

namespace Tests\Unit;

use DracoInsomnis\Core\UploadsLock;
use PHPUnit\Framework\TestCase;

final class UploadsLockTest extends TestCase
{
    private string $root;
    /** @var array<string, string> */
    private array $dirs;

    protected function setUp(): void
    {
        $this->root = sys_get_temp_dir() . '/draco-ul-' . getmypid() . '-' . bin2hex(random_bytes(3));
        mkdir($this->root . '/img', 0777, true);
        mkdir($this->root . '/upload', 0777, true);
        mkdir($this->root . '/bak', 0777, true);
        file_put_contents($this->root . '/img/.htaccess', "# a module's own rule\nOptions -Indexes\n");
        $this->dirs = [$this->root . '/img' => 'https://shop.test/img/', $this->root . '/upload' => 'https://shop.test/upload'];
    }

    protected function tearDown(): void
    {
        exec('rm -rf ' . escapeshellarg($this->root));
    }

    /** A server that obeys the .htaccess of each folder (Apache, LiteSpeed). */
    private function apache(int $home = 200): \Closure
    {
        $map = array_flip($this->dirs);

        return function (string $url) use ($map, $home): int {
            if ($url === 'https://shop.test/') {
                return $home;
            }
            $path = (string) parse_url($url, PHP_URL_PATH);
            foreach ($map as $base => $dir) {
                $b = (string) parse_url(rtrim($base, '/') . '/', PHP_URL_PATH);
                if (str_starts_with($path, $b)) {
                    $ht = is_file($dir . '/.htaccess') ? (string) file_get_contents($dir . '/.htaccess') : '';

                    return UploadsLock::has($ht) && UploadsLock::denies(basename($path)) ? 403 : 200;
                }
            }

            return 404;
        };
    }

    private function noWait(): \Closure
    {
        return static function (): void {
        };
    }

    public function test_the_section_names_what_it_denies(): void
    {
        foreach (['shell.php', 'x.PHP', 'a.php7', 'b.phtml', 'c.phar', 'd.pht', 'e.phps', 'f.php.jpg'] as $bad) {
            $this->assertTrue(UploadsLock::denies($bad), $bad);
        }
        foreach (['photo.jpg', 'phpinfo.png', 'doc.pdf', 'x.phpx'] as $good) {
            $this->assertFalse(UploadsLock::denies($good), $good);
        }
    }

    public function test_lock_writes_every_folder_keeps_what_was_there_and_removes_the_probes(): void
    {
        $this->assertSame(UploadsLock::OK, UploadsLock::lock($this->dirs, $this->apache(), 'https://shop.test/', '', $this->root . '/bak', $this->noWait()));
        $img = (string) file_get_contents($this->root . '/img/.htaccess');
        $this->assertStringEndsWith(UploadsLock::END . "\n", $img, 'last, so no earlier <Files> rule of the CMS can undo it');
        $this->assertStringContainsString('Options -Indexes', $img, "the module's own rule stays");
        $this->assertTrue(UploadsLock::has((string) file_get_contents($this->root . '/upload/.htaccess')));
        $this->assertSame([], glob($this->root . '/*/draco-probe-*') ?: [], 'no probe left behind');
        $this->assertCount(1, glob($this->root . '/bak/*.bak') ?: [], 'a copy of the file it changed');
        // Twice changes nothing.
        $this->assertSame(UploadsLock::OK, UploadsLock::lock($this->dirs, $this->apache(), 'https://shop.test/', '', $this->root . '/bak', $this->noWait()));
        $this->assertSame($img, (string) file_get_contents($this->root . '/img/.htaccess'));
    }

    public function test_a_server_that_ignores_it_gets_everything_back(): void
    {
        $nginx = static fn (string $url): int => 200;
        $this->assertSame(UploadsLock::NOT_EFFECTIVE, UploadsLock::lock($this->dirs, $nginx, 'https://shop.test/', '', $this->root . '/bak', $this->noWait()));
        $this->assertSame("# a module's own rule\nOptions -Indexes\n", file_get_contents($this->root . '/img/.htaccess'));
        $this->assertFileDoesNotExist($this->root . '/upload/.htaccess', 'a file it created is removed again');
        $this->assertSame([], glob($this->root . '/*/draco-probe-*') ?: []);
    }

    public function test_a_site_that_stops_answering_gets_everything_back(): void
    {
        $this->assertSame(UploadsLock::SITE_DOWN, UploadsLock::lock($this->dirs, $this->apache(500), 'https://shop.test/', '', $this->root . '/bak', $this->noWait()));
        $this->assertFalse(UploadsLock::has((string) file_get_contents($this->root . '/img/.htaccess')));
    }

    public function test_unlock_takes_only_its_section_away(): void
    {
        UploadsLock::lock($this->dirs, $this->apache(), 'https://shop.test/', '', $this->root . '/bak', $this->noWait());
        $this->assertSame(UploadsLock::OFF, UploadsLock::unlock($this->dirs, $this->root . '/bak'));
        $this->assertSame("# a module's own rule\nOptions -Indexes\n", file_get_contents($this->root . '/img/.htaccess'));
        $this->assertFileDoesNotExist($this->root . '/upload/.htaccess');
    }

    public function test_verify_only_asks(): void
    {
        file_put_contents($this->root . '/upload/.htaccess', UploadsLock::section());
        file_put_contents($this->root . '/img/.htaccess', UploadsLock::section());
        $this->assertSame(UploadsLock::ALREADY, UploadsLock::verify($this->dirs, $this->apache(), $this->noWait()));
        $this->assertSame(UploadsLock::NOT_EFFECTIVE, UploadsLock::verify($this->dirs, static fn (): int => 200, $this->noWait()));
        $this->assertSame([], glob($this->root . '/*/draco-probe-*') ?: []);
    }

    public function test_a_folder_it_cannot_write_changes_nothing(): void
    {
        $dirs = $this->dirs + [$this->root . '/missing' => 'https://shop.test/missing/'];
        $this->assertSame(UploadsLock::NO_WRITE, UploadsLock::lock($dirs, $this->apache(), 'https://shop.test/', '', $this->root . '/bak', $this->noWait()));
        $this->assertFalse(UploadsLock::has((string) file_get_contents($this->root . '/img/.htaccess')));
    }
}
