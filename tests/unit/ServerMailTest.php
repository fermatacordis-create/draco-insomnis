<?php
declare(strict_types=1);

namespace Tests\Unit;

use DracoInsomnis\Server\Config;
use DracoInsomnis\Server\Mailer;
use DracoInsomnis\Server\ServerHost;
use PHPUnit\Framework\TestCase;

require_once dirname(__DIR__, 2) . '/server/autoload.php';

/** The server edition's mail: requests leave it in their folder, root sends it through the mailbox. */
final class ServerMailTest extends TestCase
{
    private string $dir;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/draco-mail-' . getmypid() . '-' . bin2hex(random_bytes(3));
        mkdir($this->dir . '/state/u33', 0777, true);
        file_put_contents($this->dir . '/draco.ini', "notify = \"owner@example.test\"\n");
        putenv('DRACO_CONFIG=' . $this->dir . '/draco.ini');
    }

    protected function tearDown(): void
    {
        putenv('DRACO_CONFIG');
        exec('rm -rf ' . escapeshellarg($this->dir));
    }

    public function test_without_a_mailbox_nothing_is_queued(): void
    {
        $this->assertFalse(Mailer::configured(Config::forHost('')));
        $this->assertSame('no smtp_host in draco.ini', Mailer::send(Config::forHost(''), 'a@example.test', 's', 'b'));
        $this->assertSame([], Mailer::waiting($this->dir . '/state'));
    }

    public function test_a_request_queues_and_root_sends_it(): void
    {
        Config::set('smtp_host', 'smtp.example.test');
        Config::set('smtp_user', 'draco@example.test');
        $settings = Config::forHost('');
        $this->assertSame('draco@example.test', Mailer::from($settings), 'the mailbox is the sender');
        $host = new ServerHost($settings, $this->dir . '/state/u33');
        $host->notifyOwner('Review request', 'Someone asks to be let in.');
        $this->assertSame(['u33' => 1], Mailer::waiting($this->dir . '/state'));
        $files = glob($this->dir . '/state/u33/outbox/*.json') ?: [];
        $this->assertSame('0700', substr(sprintf('%o', fileperms(dirname($files[0]))), -4), 'only that PHP user and root');

        $seen = [];
        $fail = static function (array $s, string $to, string $subject, string $body) use (&$seen): string {
            $seen[] = $to;

            return 'no connection to smtp.example.test:587';
        };
        $this->assertSame([0, 1, 0], Mailer::flush($this->dir . '/state', $fail));
        $this->assertSame(['u33' => 1], Mailer::waiting($this->dir . '/state'), 'kept for the next minute');
        $this->assertSame('no connection to smtp.example.test:587', Mailer::status($this->dir . '/state')['error']);

        $ok = static fn (): string => '';
        $this->assertSame([1, 0, 0], Mailer::flush($this->dir . '/state', $ok));
        $this->assertSame([], Mailer::waiting($this->dir . '/state'));
        $this->assertSame(['owner@example.test'], $seen);
    }

    public function test_a_message_that_keeps_failing_is_dropped_after_three_days(): void
    {
        Config::set('smtp_host', 'smtp.example.test');
        Mailer::queue($this->dir . '/state/u33', 'owner@example.test', 's', 'b');
        $fail = static fn (): string => 'refused';
        $this->assertSame([0, 0, 1], Mailer::flush($this->dir . '/state', $fail, time() + Mailer::GIVE_UP + 60));
        $this->assertSame([], Mailer::waiting($this->dir . '/state'));
    }

    public function test_the_password_file_is_for_root_only_and_never_in_draco_ini(): void
    {
        $this->assertTrue(Mailer::savePassword('s3cret'));
        $this->assertSame($this->dir . '/smtp-password', Mailer::passwordFile());
        $this->assertSame('0600', substr(sprintf('%o', fileperms(Mailer::passwordFile())), -4));
        $this->assertSame('s3cret', Mailer::password());
        $this->assertStringNotContainsString('s3cret', (string) file_get_contents($this->dir . '/draco.ini'));
        Config::set('smtp_host', 'smtp.example.test');
        Config::set('smtp_user', 'u@example.test');
        unlink(Mailer::passwordFile());
        $this->assertSame('no password: run "sudo draco mail password"', Mailer::send(Config::forHost(''), 'a@example.test', 's', 'b'));
    }
}
