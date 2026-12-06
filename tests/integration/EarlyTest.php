<?php
declare(strict_types=1);

namespace Tests\Integration;

use DracoInsomnis\Core\EarlyGuard;
use DracoInsomnis\Core\Request;
use DracoInsomnis\Firewall\Early;
use DracoInsomnis\Firewall\Waf;
use DracoInsomnis\Shield\Store;

/**
 * The WordPress half of early protection: the configuration file the guard reads, kept up to date, and
 * the guard's events brought into the firewall's list. Writing .htaccess / .user.ini needs a real web
 * server and is checked by hand on the lab (the CLI here is neither Apache nor PHP-FPM).
 */
final class EarlyTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        update_option(Waf::OPTION_ENABLED, 'yes');
        update_option(Waf::OPTION_MODE, 'block');
        wp_delete_file(Early::configFile());
        wp_delete_file(Early::logFile());
    }

    protected function tearDown(): void
    {
        wp_delete_file(Early::configFile());
        wp_delete_file(Early::logFile());
        parent::tearDown();
    }

    /** @return array<string, mixed> */
    private static function config(): array
    {
        clearstatcache();
        $c = is_file(Early::configFile()) ? include Early::configFile() : [];

        return is_array($c) ? $c : [];
    }

    public function test_nothing_is_written_while_it_is_off(): void
    {
        $this->assertTrue(Early::refresh());
        $this->assertFileDoesNotExist(Early::configFile());
        $this->assertSame(Early::OFF, Early::status()['state']);
    }

    public function test_the_config_follows_the_firewall_and_the_block_list(): void
    {
        update_option(Early::OPTION, 'yes');
        Early::register();
        $this->assertTrue(Early::refresh());
        $c = self::config();
        $this->assertSame('block', $c['mode']);
        $this->assertSame(32, strlen((string) $c['probe']));
        $this->assertGreaterThan(time() + EarlyGuard::EXPIRES_AFTER - 60, $c['expires']);
        $probe = $c['probe'];

        update_option(Waf::OPTION_MODE, 'log');
        $this->assertSame('log', self::config()['mode'], 'changing the firewall rewrites the file');
        Store::block('ip', '198.51.100.9', 7, 'test');
        Store::block('net', '192.0.2.0/24', 7, 'test');
        $c = self::config();
        $this->assertContains('198.51.100.9', $c['blocked']);
        $this->assertContains('192.0.2.0/24', $c['blocked']);
        $this->assertSame($probe, $c['probe'], 'the probe token is kept');
        update_option(Waf::OPTION_ENABLED, 'no');
        $this->assertSame('off', self::config()['mode']);
    }

    public function test_the_guards_events_reach_the_firewall_list(): void
    {
        update_option(Early::OPTION, 'yes');
        wp_mkdir_p(Early::dir());
        $r = new Request('GET', '/', '', [], [], 'sqlmap/1.8', 'sqlmap/1.8', '10.0.0.1');
        file_put_contents(Early::logFile(), implode('', [
            EarlyGuard::logLine($r, self::VISITOR_IP, 'scanner', 'block', time()),
            EarlyGuard::logLine($r, self::VISITOR_IP, 'blocked', 'block', time()),
            "junk\n",
        ]));
        Early::import();
        $this->assertFileDoesNotExist(Early::logFile());
        $this->assertSame(['waf_scanner' => 1], Store::wafSummary(1)['rules']);
        Early::import(); // nothing left: no second count
        $this->assertSame(['waf_scanner' => 1], Store::wafSummary(1)['rules']);
    }

    public function test_switching_off_removes_the_config(): void
    {
        update_option(Early::OPTION, 'yes');
        Early::refresh();
        $this->assertFileExists(Early::configFile());
        $this->assertSame(Early::OFF, Early::set(false));
        $this->assertFileDoesNotExist(Early::configFile());
        $this->assertFalse(Early::enabled());
    }

    /** uninstall.php keeps the stub after .user.ini: switching off must not forget where the line was. */
    public function test_switching_off_keeps_the_server_kind(): void
    {
        update_option(Early::OPTION, 'yes');
        update_option(Early::OPTION_STATUS, ['state' => Early::OK, 'kind' => 'user_ini', 'at' => '']);
        $this->assertSame(Early::OFF, Early::set(false));
        $this->assertSame('user_ini', Early::status()['kind']);
    }
}
