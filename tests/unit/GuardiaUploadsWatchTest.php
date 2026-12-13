<?php
declare(strict_types=1);

namespace Tests\Unit;

use DracoInsomnis\Guardia\Diff;
use DracoInsomnis\Guardia\UploadsRules;
use DracoInsomnis\Guardia\UploadsWatch;
use PHPUnit\Framework\TestCase;

/** Uploads, phase 2: the hourly look finds what the last scan did not see; the scan reads what the rule refuses. */
final class GuardiaUploadsWatchTest extends TestCase
{
    public function test_only_files_the_last_scan_did_not_see_start_a_scan(): void
    {
        $known = [
            'upload_php|index.php' => ['state' => Diff::PRESENT],
            'upload_php|2026/12/back.php' => ['state' => Diff::MISSING],
            'upload_php|2026/12/again.php' => ['state' => Diff::REAPPEARED],
            'admin|2026/12/x.php' => ['state' => Diff::PRESENT],
        ];
        $listed = ['index.php', '2026/12/back.php', '2026/12/again.php', '2026/12/x.php', '2026/12/shell.php.jpg'];
        $this->assertSame(['2026/12/back.php', '2026/12/x.php', '2026/12/shell.php.jpg'], UploadsWatch::unseen($listed, $known));
        $this->assertSame([], UploadsWatch::unseen(['index.php'], $known));
    }

    public function test_at_most_fifty(): void
    {
        $listed = array_map(static fn (int $i): string => "f$i.php", range(1, 80));
        $this->assertCount(50, UploadsWatch::unseen($listed, []));
    }

    public function test_the_scan_reads_every_name_the_rule_refuses_to_run(): void
    {
        foreach (['a.php', 'b.PHP7', 'c.phtml', 'd.phar', 'e.pht', 'f.phps', 'shell.php.jpg', 'x.php5.png', 'wp-config.php.bak'] as $name) {
            $this->assertSame(1, preg_match(UploadsRules::PHP_NAME, $name), $name);
            $this->assertSame(1, preg_match('/' . UploadsRules::PATTERN . '/', $name), $name);
        }
        foreach (['photo.jpg', 'php.jpg', 'x.phpx', 'notes.txt', 'graph.php-data.json'] as $name) {
            $this->assertSame(0, preg_match(UploadsRules::PHP_NAME, $name), $name);
        }
    }
}
