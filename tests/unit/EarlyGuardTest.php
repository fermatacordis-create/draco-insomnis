<?php

declare(strict_types=1);

namespace Tests\Unit;

use DracoInsomnis\Core\EarlyGuard;
use DracoInsomnis\Core\Request;
use PHPUnit\Framework\TestCase;

foreach (['NetList', 'WafRules', 'Request', 'BotLists', 'EarlyGuard'] as $draco_class) {
    require_once dirname(__DIR__, 2) . '/src/Core/' . $draco_class . '.php';
}

/**
 * The early guard runs before WordPress: what it lets through, what it stops, and the server lines it
 * writes. A mistake here takes a whole site down, so the file edits are checked as carefully as the rules.
 */
final class EarlyGuardTest extends TestCase
{
    private const NOW = 1_800_000_000;
    private const SCANNER = 'sqlmap/1.8#stable (https://sqlmap.org)';

    /** @param array<string, mixed> $over @return array<string, mixed> */
    private static function config(array $over = []): array
    {
        return $over + [
            'mode' => 'block',
            'admin_ips' => [],
            'blocked' => [],
            'proxy_header' => '',
            'trusted_proxies' => '',
            'login_cookie' => 'wordpress_logged_in_abc',
            'probe' => str_repeat('a', 32),
            'expires' => self::NOW + 3600,
        ];
    }

    private static function req(string $method = 'GET', string $path = '/', string $ua = 'Mozilla/5.0', string $ip = '203.0.113.7'): Request
    {
        return new Request($method, $path, '', [], [], $ua, $ua, $ip);
    }

    public function test_an_attack_is_blocked_in_block_mode_and_logged_in_log_mode(): void
    {
        $d = EarlyGuard::decide(self::config(), self::req(ua: self::SCANNER), [], self::NOW);
        $this->assertSame(['action' => 'block', 'rule' => 'scanner', 'ip' => '203.0.113.7'], $d);
        $d = EarlyGuard::decide(self::config(['mode' => 'log']), self::req(ua: self::SCANNER), [], self::NOW);
        $this->assertSame('log', $d['action']);
    }

    private const CLAUDE = 'Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)';

    /** @param array<string, mixed> $over @return array<string, mixed> */
    private static function withBots(string $botsMode, array $over = []): array
    {
        return self::config($over + [
            'bots_mode' => $botsMode,
            'bots' => ['anthropic' => ['at' => self::NOW - 3600, 'nets' => ['216.73.216.0/22']]],
        ]);
    }

    public function test_a_fake_crawler_is_refused_even_with_the_firewall_off(): void
    {
        $fake = self::req(ua: self::CLAUDE);
        $this->assertSame(['action' => 'block', 'rule' => 'fake_bot', 'ip' => '203.0.113.7'], EarlyGuard::decide(self::withBots('block', ['mode' => 'off']), $fake, [], self::NOW));
        $this->assertSame('log', EarlyGuard::decide(self::withBots('log'), $fake, [], self::NOW)['action']);
        $this->assertSame('pass', EarlyGuard::decide(self::withBots('off', ['mode' => 'off']), $fake, [], self::NOW)['action']);
    }

    public function test_the_real_crawler_and_people_pass(): void
    {
        $this->assertSame('pass', EarlyGuard::decide(self::withBots('block'), self::req(ua: self::CLAUDE, ip: '216.73.217.40'), [], self::NOW)['action']);
        $this->assertSame('pass', EarlyGuard::decide(self::withBots('block', ['mode' => 'off']), self::req(), [], self::NOW)['action']);
        $this->assertSame('pass', EarlyGuard::decide(self::withBots('block'), self::req(ua: self::CLAUDE), ['wordpress_logged_in_abc'], self::NOW)['action']);
        $this->assertSame('pass', EarlyGuard::decide(self::withBots('block', ['admin_ips' => ['203.0.113.7']]), self::req(ua: self::CLAUDE), [], self::NOW)['action']);
        // A stale list never refuses anyone.
        $stale = self::withBots('block', ['bots' => ['anthropic' => ['at' => self::NOW - 30 * 86400, 'nets' => ['216.73.216.0/22']]]]);
        $this->assertSame('pass', EarlyGuard::decide($stale, self::req(ua: self::CLAUDE), [], self::NOW)['action']);
    }

    public function test_with_the_crawler_check_on_the_firewall_rules_still_follow_their_own_mode(): void
    {
        $this->assertSame('scanner', EarlyGuard::decide(self::withBots('log'), self::req(ua: self::SCANNER), [], self::NOW)['rule']);
        $this->assertSame('pass', EarlyGuard::decide(self::withBots('block', ['mode' => 'off']), self::req(ua: self::SCANNER), [], self::NOW)['action']);
    }

    public function test_an_ordinary_visit_passes(): void
    {
        $this->assertSame('pass', EarlyGuard::decide(self::config(), self::req(), [], self::NOW)['action']);
    }

    public function test_it_goes_quiet_when_off_or_expired(): void
    {
        foreach ([self::config(['mode' => 'off']), self::config(['mode' => '']), self::config(['expires' => self::NOW - 1]), []] as $config) {
            $this->assertSame('pass', EarlyGuard::decide($config, self::req(ua: self::SCANNER), [], self::NOW)['action']);
        }
    }

    public function test_a_login_cookie_or_an_admin_address_is_left_to_the_normal_firewall(): void
    {
        $this->assertSame('pass', EarlyGuard::decide(self::config(), self::req(ua: self::SCANNER), ['wordpress_logged_in_abc'], self::NOW)['action']);
        // Another site's cookie on the same domain is not ours.
        $this->assertSame('block', EarlyGuard::decide(self::config(), self::req(ua: self::SCANNER), ['wordpress_logged_in_xyz'], self::NOW)['action']);
        $this->assertSame('pass', EarlyGuard::decide(self::config(['admin_ips' => ['203.0.113.7']]), self::req(ua: self::SCANNER), [], self::NOW)['action']);
    }

    public function test_a_blocked_address_is_refused_only_where_it_matters(): void
    {
        $config = self::config(['blocked' => ['203.0.113.0/24']]);
        $this->assertSame('pass', EarlyGuard::decide($config, self::req(), [], self::NOW)['action']);
        foreach ([self::req('POST'), self::req('GET', '/wp-login.php'), self::req('GET', '/blog/xmlrpc.php')] as $r) {
            $this->assertSame(['action' => 'block', 'rule' => 'blocked', 'ip' => '203.0.113.7'], EarlyGuard::decide($config, $r, [], self::NOW));
        }
        $this->assertSame('pass', EarlyGuard::decide(self::config(['blocked' => ['198.51.100.1']]), self::req('POST'), [], self::NOW)['action']);
    }

    public function test_the_probe_needs_the_exact_token(): void
    {
        $config = self::config();
        $this->assertTrue(EarlyGuard::isProbe($config, str_repeat('a', 32)));
        $this->assertFalse(EarlyGuard::isProbe($config, ''));
        $this->assertFalse(EarlyGuard::isProbe($config, 'a'));
        $this->assertFalse(EarlyGuard::isProbe(self::config(['probe' => '']), ''));
    }

    public function test_a_log_line_reads_back_and_junk_does_not(): void
    {
        $line = EarlyGuard::logLine(self::req('POST', '/wp-login.php', self::SCANNER), '203.0.113.7', 'scanner', 'block', self::NOW);
        $this->assertStringEndsWith("\n", $line);
        $this->assertSame(1, substr_count($line, "\n"));
        $back = EarlyGuard::parseLine($line);
        $this->assertNotNull($back);
        $this->assertSame(['scanner', 'block', '203.0.113.7', 'POST', '/wp-login.php', (string) self::NOW], [$back['rule'], $back['action'], $back['ip'], $back['method'], $back['path'], $back['t']]);
        $this->assertNull(EarlyGuard::parseLine('not json'));
        $this->assertNull(EarlyGuard::parseLine('{"t":1,"ip":"x","rule":"scanner","action":"block"}'));
        $this->assertNull(EarlyGuard::parseLine('{"t":1,"ip":"1.2.3.4","rule":"<script>","action":"block"}'));
    }

    public function test_the_config_file_returns_what_was_written(): void
    {
        $config = self::config(['blocked' => ["10.0.0.1", "it's"]]);
        $file = tempnam(sys_get_temp_dir(), 'early');
        file_put_contents($file, EarlyGuard::configPhp($config));
        $this->assertSame($config, include $file);
        unlink($file);
    }

    public function test_the_stub_does_nothing_when_the_guard_is_gone(): void
    {
        $stub = EarlyGuard::stub('/nowhere/EarlyRun.php', '/up/early-config.php');
        $file = tempnam(sys_get_temp_dir(), 'stub');
        file_put_contents($file, $stub);
        include $file;
        unlink($file);
        $this->assertFalse(defined('DRACO_INSOMNIS_EARLY'));
    }

    /** The guard is a class (Plugin Check: nothing runs when its file is opened on its own); the stub calls it. */
    public function test_the_stub_calls_the_guard_class(): void
    {
        $stub = EarlyGuard::stub('/plugins/draco-insomnis/src/Core/EarlyRun.php', '/up/early-config.php');
        $this->assertStringContainsString("class_exists('DracoInsomnis\\\\Core\\\\EarlyRun', false)", $stub);
        $this->assertStringContainsString('\\DracoInsomnis\\Core\\EarlyRun::run(DRACO_INSOMNIS_EARLY);', $stub);
        $file = tempnam(sys_get_temp_dir(), 'stub');
        file_put_contents($file, $stub);
        exec(escapeshellarg(PHP_BINARY) . ' -l ' . escapeshellarg($file), $out, $code);
        unlink($file);
        $this->assertSame(0, $code);
    }

    public function test_server_lines_are_added_once_and_removed_cleanly(): void
    {
        $original = "# BEGIN WordPress\nRewriteEngine On\n# END WordPress\n";
        foreach (['htaccess', 'user_ini'] as $kind) {
            $once = EarlyGuard::apply($original, $kind, '/var/www/draco-insomnis-early.php');
            $this->assertTrue(EarlyGuard::has($once));
            $this->assertStringStartsWith($kind === 'htaccess' ? '# BEGIN Draco Early' : '; BEGIN Draco Early', $once);
            $this->assertSame($once, EarlyGuard::apply($once, $kind, '/var/www/draco-insomnis-early.php'));
            $this->assertSame($original, ltrim(EarlyGuard::strip($once), "\n"));
            $this->assertStringContainsString('# END WordPress', $once);
            $this->assertFalse(EarlyGuard::otherPrepend($once));
        }
        $this->assertSame('', EarlyGuard::strip(EarlyGuard::section('user_ini', '/x.php')));
        $this->assertStringNotContainsString('"evil', EarlyGuard::section('htaccess', '/x"evil.php'));
    }

    public function test_another_prepend_is_seen(): void
    {
        $this->assertTrue(EarlyGuard::otherPrepend("auto_prepend_file = '/home/u/wordfence-waf.php'\n"));
        $this->assertTrue(EarlyGuard::otherPrepend("<IfModule mod_php7.c>\n  php_value auto_prepend_file '/w.php'\n</IfModule>\n"));
        $this->assertFalse(EarlyGuard::otherPrepend("; auto_prepend_file is not set here\n"));
        $this->assertFalse(EarlyGuard::otherPrepend(''));
    }

    public function test_where_to_write_follows_the_server(): void
    {
        $this->assertSame('htaccess', EarlyGuard::kind('apache2handler', '.user.ini'));
        $this->assertSame('htaccess', EarlyGuard::kind('litespeed', ''));
        $this->assertSame('user_ini', EarlyGuard::kind('fpm-fcgi', '.user.ini'));
        $this->assertSame('', EarlyGuard::kind('fpm-fcgi', ''));
        $this->assertSame('', EarlyGuard::kind('cli', '.user.ini'));
    }
}
