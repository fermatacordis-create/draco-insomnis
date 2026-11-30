<?php
declare(strict_types=1);

namespace Tests\Unit;

use DracoInsomnis\Core\Clam;
use DracoInsomnis\Core\UploadScan;
use PHPUnit\Framework\TestCase;

/** ClamAV client and upload scan (docs/adr/0008): what can be checked without a clamd. */
final class ClamTest extends TestCase
{
    public function test_answers_of_clamd(): void
    {
        $this->assertSame(['status' => 'clean', 'signature' => '', 'detail' => ''], Clam::verdict('stream: OK'));
        $this->assertSame(['status' => 'infected', 'signature' => 'Win.Test.EICAR_HDB-1', 'detail' => ''], Clam::verdict("stream: Win.Test.EICAR_HDB-1 FOUND\n"));
        $this->assertSame('skipped', Clam::verdict('INSTREAM size limit exceeded. ERROR')['status']);
        $this->assertSame('error', Clam::verdict('')['status']);
        $this->assertSame('Can\'t allocate memory', Clam::verdict("Can't allocate memory ERROR")['detail']);
    }

    public function test_socket_addresses(): void
    {
        $this->assertSame('unix:///var/run/clamav/clamd.ctl', Clam::addressOf('/var/run/clamav/clamd.ctl'));
        $this->assertSame('unix:///run/clamd.scan/clamd.sock', Clam::addressOf('unix:///run/clamd.scan/clamd.sock'));
        $this->assertSame('tcp://127.0.0.1:3310', Clam::addressOf('127.0.0.1:3310'));
        $this->assertSame('tcp://clamav:3310', Clam::addressOf('tcp://clamav:3310'));
        $this->assertSame('', Clam::addressOf('http://evil.example/'));
        $this->assertSame('', Clam::addressOf('clamav'));
    }

    public function test_no_clamd_is_an_error_that_says_so(): void
    {
        $clam = new Clam('/nonexistent/clamd.sock', 1.0);
        $this->assertFalse($clam->ping());
        $this->assertNull($clam->version());
        $this->assertSame('clamd does not answer', $clam->scanString('x')['detail']);
        $this->assertSame('skipped', $clam->scanFile('/nonexistent/file')['status']);
    }

    public function test_the_protocol_against_a_stand_in_clamd(): void
    {
        $proc = proc_open([PHP_BINARY, dirname(__DIR__) . '/fixtures/fake-clamd.php', '10'], [1 => ['pipe', 'w']], $pipes);
        $this->assertIsResource($proc);
        try {
            $port = (int) substr(trim((string) fgets($pipes[1])), 5);
            $clam = new Clam('127.0.0.1:' . $port, 5.0);
            $this->assertSame('tcp://127.0.0.1:' . $port, $clam->address());
            $this->assertTrue($clam->ping());
            $this->assertSame(['engine' => '1.4.6', 'signatures' => '27843', 'date' => gmmktime(8, 23, 1, 11, 30, 2026)], $clam->version());
            $this->assertSame('clean', $clam->scanString('hello')['status']);
            // Over several chunks of the stream.
            $big = str_repeat('a', 200000) . 'DRACO_TEST_WEB_SHELL_MARKER';
            $this->assertSame(['status' => 'infected', 'signature' => 'Draco.Test.WebShell', 'detail' => ''], $clam->scanString($big));
            $f = tempnam(sys_get_temp_dir(), 'clam');
            file_put_contents($f, '<?php /* DRACO_TEST_WEB_SHELL_MARKER */');
            $this->assertSame('infected', $clam->scanFile($f)['status']);
            $small = new Clam('127.0.0.1:' . $port, 5.0, 10);
            $this->assertSame(['status' => 'skipped', 'signature' => '', 'detail' => 'larger than 0 MB'], $small->scanFile($f));
            unlink($f);
        } finally {
            proc_terminate($proc);
            proc_close($proc);
        }
    }

    public function test_clamd_15_without_the_version_command(): void
    {
        $proc = proc_open([PHP_BINARY, dirname(__DIR__) . '/fixtures/fake-clamd.php', '5', 'no-version'], [1 => ['pipe', 'w']], $pipes);
        $this->assertIsResource($proc);
        try {
            $clam = new Clam('127.0.0.1:' . (int) substr(trim((string) fgets($pipes[1])), 5), 5.0);
            $this->assertSame(['engine' => '1.5.4', 'signatures' => '28197', 'date' => gmmktime(7, 27, 54, 11, 30, 2026)], $clam->version());
        } finally {
            proc_terminate($proc);
            proc_close($proc);
        }
        $this->assertNull(Clam::parseVersion('COMMAND UNAVAILABLE'));
        $this->assertSame(['engine' => '1.5.4', 'signatures' => '', 'date' => 0], Clam::parseVersion('ClamAV 1.5.4'));
    }

    public function test_files_of_a_request_nested_fields_included(): void
    {
        $files = [
            'avatar' => ['name' => 'me.png', 'type' => 'image/png', 'tmp_name' => '/tmp/php1', 'error' => UPLOAD_ERR_OK, 'size' => 10],
            'empty' => ['name' => '', 'type' => '', 'tmp_name' => '', 'error' => UPLOAD_ERR_NO_FILE, 'size' => 0],
            'docs' => [
                'name' => ['a' => '../../x.php', 'b' => 'y.pdf'],
                'tmp_name' => ['a' => '/tmp/php2', 'b' => '/tmp/php3'],
                'error' => ['a' => UPLOAD_ERR_OK, 'b' => UPLOAD_ERR_PARTIAL],
                'size' => ['a' => 5, 'b' => 7],
            ],
            'not-a-file' => 'string',
        ];
        $got = UploadScan::files($files, static fn (string $p): bool => $p !== '/tmp/forged');
        $this->assertSame([
            ['field' => 'avatar', 'name' => 'me.png', 'tmp' => '/tmp/php1', 'size' => 10],
            ['field' => 'docs[a]', 'name' => 'x.php', 'tmp' => '/tmp/php2', 'size' => 5],
        ], $got);
        // Only what PHP itself received as an upload.
        $this->assertSame([], UploadScan::files(['f' => ['name' => 'a', 'tmp_name' => '/tmp/forged', 'error' => 0, 'size' => 1]], static fn (string $p): bool => $p !== '/tmp/forged'));
    }

    public function test_server_edition_starts_off_and_fails_open(): void
    {
        $root = dirname(__DIR__, 2);
        $this->assertStringContainsString("'clam_mode' => 'off'", (string) file_get_contents($root . '/server/src/Config.php'));
        $guard = (string) file_get_contents($root . '/server/src/Guard.php');
        $this->assertStringContainsString("\$clam === 'off' && \$host->setting('headers') === ''", $guard, 'clam_mode alone keeps the guard on');
        $scan = (string) file_get_contents($root . '/src/Core/UploadScan.php');
        $this->assertMatchesRegularExpression("/'no clamd'\) \{\s*return null;/", $scan, 'no clamd here: let it through, write nothing');
    }
}
