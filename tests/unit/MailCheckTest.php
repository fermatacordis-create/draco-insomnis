<?php
declare(strict_types=1);

namespace Tests\Unit;

use DracoInsomnis\Core\MailCheck;
use PHPUnit\Framework\TestCase;

final class MailCheckTest extends TestCase
{
    public function test_what_each_setting_means(): void
    {
        $this->assertSame(MailCheck::LOCAL, MailCheck::verdict('mail'));
        $this->assertSame(MailCheck::LOCAL, MailCheck::verdict('sendmail'));
        $this->assertSame(MailCheck::LOCAL, MailCheck::verdict('smtp', ''), 'SMTP chosen without a server is still mail()');
        $this->assertSame(MailCheck::OFF, MailCheck::verdict('off'));
        $this->assertSame(MailCheck::SMTP, MailCheck::verdict('smtp', 'smtp.example.com', 'tls'));
        $this->assertSame(MailCheck::SMTP, MailCheck::verdict('SMTP', 'smtp.example.com', 'ssl'));
        $this->assertSame(MailCheck::SMTP_PLAIN, MailCheck::verdict('smtp', 'smtp.example.com', 'none'));
        $this->assertSame(MailCheck::SMTP, MailCheck::verdict('smtp', 'smtp.example.com', '', false), 'no password, nothing to leak');
        $this->assertSame(MailCheck::SMTP, MailCheck::verdict('smtp', 'localhost', ''), 'a relay on the same server');
    }

    public function test_moodle_hosts(): void
    {
        $this->assertSame('smtp.example.com', MailCheck::firstHost('smtp.example.com:587;backup.example.com'));
        $this->assertSame('', MailCheck::firstHost(''));
    }

    public function test_the_log_keeps_the_last_twenty_newest_first(): void
    {
        $log = [];
        for ($i = 1; $i <= 25; $i++) {
            $log = MailCheck::push($log, 'notice', 'a@example.test', "s$i", '', $i);
        }
        $this->assertCount(MailCheck::LOG_SIZE, $log);
        $this->assertSame('s25', $log[0]['subject']);
        $back = MailCheck::decode(MailCheck::encode($log));
        $this->assertSame($log, $back);
        $this->assertSame([], MailCheck::decode('not json'));
        $this->assertSame([], MailCheck::decode('[{"x":1}]'));
    }
}
