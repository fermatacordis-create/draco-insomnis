<?php
declare(strict_types=1);

namespace Tests\Unit;

use DracoInsomnis\Guardia\CoreFiles;
use PHPUnit\Framework\TestCase;

/** «Replace with the official copy» (docs/adr/0002): where the copy is asked for, and what is refused. */
final class GuardiaOfficialUrlTest extends TestCase
{
    public function test_a_release_and_a_plain_path(): void
    {
        $this->assertSame('https://core.svn.wordpress.org/tags/6.8.3/wp-includes/version.php', CoreFiles::officialUrl('6.8.3', 'wp-includes/version.php'));
        $this->assertSame('https://core.svn.wordpress.org/tags/7.0/wp-login.php', CoreFiles::officialUrl('7.0', 'wp-login.php'));
    }

    public function test_anything_else_gives_no_address(): void
    {
        foreach (['6.9-beta1', '6.9-RC2', 'trunk', '', '6.8.3/../..'] as $v) {
            $this->assertSame('', CoreFiles::officialUrl($v, 'wp-login.php'), $v);
        }
        foreach (['../wp-config.php', '/etc/passwd', 'wp-includes/x y.php', 'wp-includes/x.php?y=1', 'wp-includes/x.php#y'] as $p) {
            $this->assertSame('', CoreFiles::officialUrl('6.8.3', $p), $p);
        }
    }
}
