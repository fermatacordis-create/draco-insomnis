<?php
declare(strict_types=1);

namespace Tests\Unit;

use DracoInsomnis\Core\Smtp;
use PHPUnit\Framework\TestCase;

/** The shared SMTP client (Drupal and the server edition), against a fake mail server on this machine. */
final class SmtpTest extends TestCase
{
    /** @var resource|null */
    private $proc = null;
    private string $file = '';

    protected function tearDown(): void
    {
        if (is_resource($this->proc)) {
            proc_terminate($this->proc);
            proc_close($this->proc);
        }
        if ($this->file !== '' && is_file($this->file)) {
            unlink($this->file);
        }
    }

    private function server(string $auth = 'plain', string $password = 'secret'): int
    {
        $this->file = (string) tempnam(sys_get_temp_dir(), 'smtp');
        $cmd = [PHP_BINARY, dirname(__DIR__) . '/fixtures/fake-smtp.php', $this->file, $auth, $password];
        $this->proc = proc_open($cmd, [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        $this->assertIsResource($this->proc);
        $port = (int) trim((string) fgets($pipes[1]));
        $this->assertGreaterThan(0, $port);

        return $port;
    }

    private function received(): string
    {
        for ($i = 0; $i < 50 && (string) @file_get_contents($this->file) === ''; $i++) {
            usleep(20000);
        }

        return (string) file_get_contents($this->file);
    }

    public function test_it_sends_with_auth_plain_and_a_safe_message(): void
    {
        $port = $this->server('plain', 'p4ss');
        $smtp = new Smtp('127.0.0.1', $port, Smtp::NONE, 'draco@example.test', 'p4ss', 5.0);
        $error = $smtp->send('draco@example.test', 'Café Draco', ['owner@example.test'], "Aviso ñ\r\nBcc: evil@example.test", "Línea 1\n.\nfin", 'reply@example.test');
        $this->assertSame('', $error);
        $got = $this->received();
        $this->assertStringContainsString('MAIL FROM:<draco@example.test>', $got);
        $this->assertStringContainsString('RCPT TO:<owner@example.test>', $got);
        $this->assertStringNotContainsString('evil@example.test>', $got, 'no header injection from the subject');
        $this->assertStringContainsString('Subject: =?UTF-8?B?', $got, 'non-ASCII subjects are encoded');
        $this->assertStringContainsString('Reply-To: <reply@example.test>', $got);
        preg_match('/DATA-BEGIN\n(.*)DATA-END/s', $got, $m);
        [, $body] = explode("\r\n\r\n", $m[1], 2);
        $this->assertSame("Línea 1\r\n.\r\nfin", base64_decode(str_replace("\r\n", '', $body)));
        $this->assertStringNotContainsString('p4ss', $smtp->transcript(), 'the password never shows');
    }

    public function test_auth_login_and_a_wrong_password(): void
    {
        $port = $this->server('login', 'right');
        $error = (new Smtp('127.0.0.1', $port, Smtp::NONE, 'u', 'wrong', 5.0))->send('a@example.test', '', ['b@example.test'], 's', 'b');
        $this->assertStringContainsString('the user or the password is wrong', $error);
        $this->assertStringNotContainsString('wrong', str_replace('is wrong', '', $error));
    }

    public function test_starttls_is_required_when_asked_for(): void
    {
        $port = $this->server('plain');
        $error = (new Smtp('127.0.0.1', $port, Smtp::TLS, 'u', 'secret', 5.0))->send('a@example.test', '', ['b@example.test'], 's', 'b');
        $this->assertSame('the server does not offer STARTTLS', $error);
        $this->assertStringNotContainsString('AUTH', $this->received(), 'no password before encryption');
    }

    public function test_the_password_never_travels_unencrypted_to_another_machine(): void
    {
        $this->assertTrue(Smtp::mayAuthenticate('127.0.0.1', false));
        $this->assertTrue(Smtp::mayAuthenticate('localhost', false));
        $this->assertFalse(Smtp::mayAuthenticate('smtp.example.com', false));
        $this->assertTrue(Smtp::mayAuthenticate('smtp.example.com', true));
    }

    public function test_nothing_is_sent_without_valid_addresses_and_no_server_is_an_answer(): void
    {
        $smtp = new Smtp('127.0.0.1', 9, Smtp::NONE, '', '', 1.0);
        $this->assertSame('no valid sender or recipient', $smtp->send('not-an-address', '', ['b@example.test'], 's', 'b'));
        $this->assertSame('no valid sender or recipient', $smtp->send('a@example.test', '', ["b@example.test\r\nRCPT TO:<c@example.test>"], 's', 'b'));
        $this->assertStringStartsWith('no connection to 127.0.0.1:9', $smtp->send('a@example.test', '', ['b@example.test'], 's', 'b'));
    }

    public function test_headers(): void
    {
        $this->assertSame('"Draco \"X\"" <a@example.test>', Smtp::mailbox('a@example.test', 'Draco "X"'));
        $this->assertSame('<a@example.test>', Smtp::mailbox("a@example.test\r\n"));
        $this->assertSame('plain', Smtp::encodeHeader("plain"));
        $this->assertSame('a b', Smtp::oneLine("a\r\nb"));
        $msg = Smtp::message('a@example.test', '', ['b@example.test'], 'S', str_repeat('x', 300), '', 0);
        foreach (explode("\r\n", $msg) as $line) {
            $this->assertLessThanOrEqual(998, strlen($line));
        }
        $this->assertStringContainsString('Content-Transfer-Encoding: base64', $msg);
    }
}
