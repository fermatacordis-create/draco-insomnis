<?php
declare(strict_types=1);

namespace Tests\Unit;

use DracoInsomnis\Login\RecoveryFileCheck;
use PHPUnit\Framework\TestCase;

/** The recovery file of docs/adr/0018: name, content and every refusal of the check. */
final class RecoveryFileCheckTest extends TestCase
{
    private string $dir = '';

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/draco-rfile-' . bin2hex(random_bytes(4));
        mkdir($this->dir);
    }

    protected function tearDown(): void
    {
        foreach (glob($this->dir . '/{,.}*', GLOB_BRACE) ?: [] as $f) {
            if (is_link($f) || is_file($f)) {
                unlink($f);
            } elseif (is_dir($f) && !in_array(basename($f), ['.', '..'], true)) {
                rmdir($f);
            }
        }
        rmdir($this->dir);
    }

    private function put(string $id, string $text): void
    {
        file_put_contents($this->dir . '/' . RecoveryFileCheck::fileName($id), $text);
    }

    public function test_name_and_content(): void
    {
        $id = RecoveryFileCheck::newId();
        $this->assertTrue(RecoveryFileCheck::validId($id));
        $this->assertNotSame($id, RecoveryFileCheck::newId());
        $this->assertSame("draco-recovery-$id.php", RecoveryFileCheck::fileName($id));
        $code = RecoveryFileCheck::newCode();
        $this->assertSame(64, strlen($code));
        $this->assertStringStartsWith('<?php http_response_code(404); exit;', RecoveryFileCheck::content($code), 'if it ever runs, it shows nothing');
        $this->assertSame($code, RecoveryFileCheck::codeIn(RecoveryFileCheck::content($code)));
        $this->assertSame($code, RecoveryFileCheck::codeIn(str_replace("\n", "\r\n", RecoveryFileCheck::content($code))), 'FTP in ASCII mode');
        $this->assertSame('', RecoveryFileCheck::codeIn(RecoveryFileCheck::content($code) . "echo 1;\n"), 'nothing else in it');
        $this->assertSame('', RecoveryFileCheck::codeIn(str_replace('404', '200', RecoveryFileCheck::content($code))));
        $this->assertFalse(RecoveryFileCheck::validId('../wp-config'));
    }

    public function test_the_right_file_in_time(): void
    {
        $id = RecoveryFileCheck::newId();
        $code = RecoveryFileCheck::newCode();
        $at = time() - 10;
        $this->assertSame(['missing', ''], RecoveryFileCheck::read($this->dir, $id, $at, time()));
        $this->put($id, RecoveryFileCheck::content($code));
        $this->assertSame(['ok', $code], RecoveryFileCheck::read($this->dir, $id, $at, time()));
        $this->assertSame(['missing', ''], RecoveryFileCheck::read($this->dir, RecoveryFileCheck::newId(), $at, time()), 'another name is another file');
        $this->assertTrue(RecoveryFileCheck::remove($this->dir, $id));
        $this->assertFileDoesNotExist($this->dir . '/' . RecoveryFileCheck::fileName($id));
    }

    public function test_refusals(): void
    {
        $id = RecoveryFileCheck::newId();
        $code = RecoveryFileCheck::newCode();
        $this->put($id, RecoveryFileCheck::content($code));
        $this->assertSame('old', RecoveryFileCheck::read($this->dir, $id, time() + 60, time() + 60)[0], 'there before the request');
        $this->assertSame('late', RecoveryFileCheck::read($this->dir, $id, time() - 10, time() + RecoveryFileCheck::TTL)[0], 'the time ran out');

        $this->put($id, str_repeat('x', RecoveryFileCheck::MAX_BYTES + 1));
        $this->assertSame('too_big', RecoveryFileCheck::read($this->dir, $id, time() - 10, time())[0]);
        $this->put($id, 'hello');
        $this->assertSame('bad_content', RecoveryFileCheck::read($this->dir, $id, time() - 10, time())[0]);

        $other = RecoveryFileCheck::newId();
        mkdir($this->dir . '/' . RecoveryFileCheck::fileName($other));
        $this->assertSame('not_plain', RecoveryFileCheck::read($this->dir, $other, time() - 10, time())[0], 'a folder');

        $link = RecoveryFileCheck::newId();
        if (@symlink($this->dir . '/' . RecoveryFileCheck::fileName($id), $this->dir . '/' . RecoveryFileCheck::fileName($link))) {
            $this->assertSame('not_plain', RecoveryFileCheck::read($this->dir, $link, time() - 10, time())[0], 'a link');
        }
    }

    public function test_an_unlock_ticket_is_not_a_recovery_ticket(): void
    {
        $id = RecoveryFileCheck::newId();
        $code = RecoveryFileCheck::newCode();
        $this->assertSame('draco-unlock-' . $id . '.php', RecoveryFileCheck::fileName($id, 'unlock'));
        $this->assertSame('draco-recovery-' . $id . '.php', RecoveryFileCheck::fileName($id));
        $this->assertSame($code, RecoveryFileCheck::codeIn(RecoveryFileCheck::content($code, 'unlock'), 'unlock'));
        $this->assertSame('', RecoveryFileCheck::codeIn(RecoveryFileCheck::content($code, 'unlock')), 'not as recovery');
        $this->assertSame('', RecoveryFileCheck::codeIn(RecoveryFileCheck::content($code), 'unlock'), 'not as unlock');
        file_put_contents($this->dir . '/' . RecoveryFileCheck::fileName($id, 'unlock'), RecoveryFileCheck::content($code, 'unlock'));
        $this->assertSame(['ok', $code], RecoveryFileCheck::read($this->dir, $id, time() - 10, time(), 'unlock'));
        $this->assertSame('missing', RecoveryFileCheck::read($this->dir, $id, time() - 10, time())[0], 'looked for under the other name');
        $this->assertTrue(RecoveryFileCheck::remove($this->dir, $id, 'unlock'));
        $this->assertFileDoesNotExist($this->dir . '/' . RecoveryFileCheck::fileName($id, 'unlock'));
    }
}
