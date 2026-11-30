<?php

declare(strict_types=1);

namespace Tests\Integration;

use DracoInsomnis\Firewall\Uploads;

/** Uploads through ClamAV in WordPress (docs/adr/0008), against the stand-in clamd of tests/fixtures. */
final class ClamUploadsTest extends TestCase
{
    /** @var resource|null */
    private $proc = null;
    private string $socket = '';
    private string $dir = '';

    protected function setUp(): void
    {
        parent::setUp();
        $this->proc = proc_open([PHP_BINARY, dirname(__DIR__) . '/fixtures/fake-clamd.php', '20'], [1 => ['pipe', 'w']], $pipes);
        $this->socket = '127.0.0.1:' . (int) substr(trim((string) fgets($pipes[1])), 5);
        $this->dir = sys_get_temp_dir() . '/draco-clam-' . getmypid();
        @mkdir($this->dir);
    }

    protected function tearDown(): void
    {
        if (is_resource($this->proc)) {
            proc_terminate($this->proc);
            proc_close($this->proc);
        }
        array_map('unlink', glob($this->dir . '/*') ?: []);
        @rmdir($this->dir);
        parent::tearDown();
    }

    /** @return array{field: string, name: string, tmp: string, size: int} */
    private function file(string $name, string $content): array
    {
        file_put_contents($this->dir . '/' . $name, $content);

        return ['field' => 'f', 'name' => $name, 'tmp' => $this->dir . '/' . $name, 'size' => strlen($content)];
    }

    /** @return array<string, string> */
    private function lastEvent(): array
    {
        global $wpdb;

        return (array) $wpdb->get_row("SELECT endpoint, verdict, reasons FROM {$wpdb->prefix}draco_events ORDER BY id DESC LIMIT 1", ARRAY_A);
    }

    public function test_off_unless_wp_config_says_so(): void
    {
        $this->assertSame('off', Uploads::mode());
    }

    public function test_log_and_block(): void
    {
        $shell = $this->file('x.php', '<?php /* DRACO_TEST_WEB_SHELL_MARKER */');
        $this->assertNull(Uploads::check('log', $this->socket, [$shell]));
        $this->assertSame(['endpoint' => 'clam:upload', 'verdict' => 'doubtful', 'reasons' => 'clam_Draco.Test.WebShell'], $this->lastEvent());
        $this->assertSame(['name' => 'x.php', 'signature' => 'Draco.Test.WebShell'], Uploads::check('block', $this->socket, [$this->file('a.txt', 'fine'), $shell]));
        $this->assertSame('bot', $this->lastEvent()['verdict']);
        $this->assertNull(Uploads::check('block', $this->socket, [$this->file('b.txt', 'fine')]));
    }

    public function test_no_clamd_lets_everything_through_and_writes_nothing(): void
    {
        global $wpdb;
        $before = (int) $wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->prefix}draco_events");
        // A socket set in wp-config.php that is not there: let it through, write it down once an hour.
        $this->assertNull(Uploads::check('block', '/nonexistent/clamd.ctl', [$this->file('x.php', 'DRACO_TEST_WEB_SHELL_MARKER')]));
        $this->assertSame($before + 1, (int) $wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->prefix}draco_events"), 'a socket that was set but does not answer is written down once');
    }
}
