<?php
declare(strict_types=1);

namespace Tests\Unit;

use PHPUnit\Framework\TestCase;

/** Which link list may run where (docs/adr/0001, 0007): checked on the source, as the plugin is built. */
final class LinkFeedsTest extends TestCase
{
    private function source(string $file): string
    {
        return (string) file_get_contents(dirname(__DIR__, 2) . '/src/Gate/' . $file);
    }

    public function test_urlhaus_stays_out_of_bundled_copies(): void
    {
        $src = $this->source('Feeds/Urlhaus.php');
        $this->assertMatchesRegularExpression('/function allowedHere\(\): bool\s*\{\s*return !Plugin::bundled\(\);/', $src);
        $this->assertMatchesRegularExpression('/function active\(\): bool\s*\{\s*return parent::active\(\)/', $src, 'URLhaus is only active where it is allowed');
        $this->assertMatchesRegularExpression('/return \$this->allowedHere\(\) && get_option/', $this->source('Feeds/LinkFeed.php'));
    }

    public function test_phishtank_and_tweetfeed_run_everywhere(): void
    {
        foreach (['Phishtank', 'Tweetfeed'] as $feed) {
            $this->assertStringNotContainsString('function allowedHere', $this->source('Feeds/' . $feed . '.php'), $feed . ' runs in bundled copies too');
        }
    }

    public function test_only_tweetfeed_is_not_verified(): void
    {
        $this->assertMatchesRegularExpression('/function verified\(\): bool\s*\{\s*return false;/', $this->source('Feeds/Tweetfeed.php'));
        $this->assertStringNotContainsString('function verified', $this->source('Feeds/Phishtank.php'));
        $this->assertStringNotContainsString('function verified', $this->source('Feeds/Urlhaus.php'));
    }

    public function test_threatfox_and_the_stale_phishing_database_are_not_used(): void
    {
        $src = strtolower($this->source('LinkCheck.php') . implode('', array_map(fn (string $f): string => $this->source('Feeds/' . $f . '.php'), ['LinkFeed', 'Urlhaus', 'Phishtank', 'Tweetfeed'])));
        $this->assertStringNotContainsString('threatfox', $src);
        $this->assertStringNotContainsString('phishing.database', $src);
        $this->assertStringNotContainsString('phishing-database', $src);
        $this->assertStringNotContainsString('phishunt', $src, 'phishunt.io mixes Safe Browsing and OpenPhish data (no commercial use)');
    }

    public function test_uninstall_removes_every_list(): void
    {
        $src = (string) file_get_contents(dirname(__DIR__, 2) . '/uninstall.php');
        foreach (['urlhaus', 'phishtank', 'tweetfeed'] as $feed) {
            $this->assertStringContainsString("'" . $feed . "'", $src, $feed . '.idx');
            $this->assertStringContainsString("'draco_" . $feed . "_state'", $src);
        }
    }
}
