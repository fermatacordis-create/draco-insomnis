<?php
declare(strict_types=1);

namespace Tests\Unit;

use DracoInsomnis\Core\Smtp;
use DracoInsomnis\Server\Config;
use DracoInsomnis\Server\ServerHost;
use DracoInsomnis\Server\Wizard;
use DracoInsomnis\Server\WizardFiles;
use DracoInsomnis\Server\WizardRoot;
use PHPUnit\Framework\TestCase;

require_once dirname(__DIR__, 2) . '/server/autoload.php';

/**
 * The server edition's web set-up (docs/adr/0014), page by page as the guard answers them, and root's
 * half (WizardRoot) on the same folders. The numbers are the cases of the baseline's table.
 */
final class ServerWizardTest extends TestCase
{
    private const HOST = 'shop.example.test';
    private const IP = '203.0.113.9';
    private string $dir;
    private string $base;
    private string $udir;
    private string $web;
    private string $secretKey;
    private string $ticket;
    private int $now;

    protected function setUp(): void
    {
        if (!WizardFiles::canVerify()) {
            $this->markTestSkipped('no sodium');
        }
        $this->dir = sys_get_temp_dir() . '/draco-wizard-' . getmypid() . '-' . bin2hex(random_bytes(3));
        $this->base = $this->dir . '/state';
        $uid = function_exists('posix_geteuid') ? posix_geteuid() : (int) getmyuid();
        $this->udir = $this->base . '/u' . $uid;
        $this->web = $this->dir . '/www';
        mkdir($this->udir, 0700, true);
        mkdir($this->web, 0755, true);
        // A mailbox, so the set-up queues its mail where the test can read it.
        file_put_contents($this->dir . '/draco.ini', "smtp_host = \"smtp.example.test\"\nsmtp_from = \"draco@example.test\"\n");
        putenv('DRACO_CONFIG=' . $this->dir . '/draco.ini');
        $pair = sodium_crypto_sign_keypair();
        $this->secretKey = sodium_crypto_sign_secretkey($pair);
        WizardFiles::useKeyForTests(base64_encode(sodium_crypto_sign_publickey($pair)));
        $this->now = time();
        $this->ticket = $this->upload();
    }

    protected function tearDown(): void
    {
        WizardFiles::useKeyForTests(null);
        putenv('DRACO_CONFIG');
        exec('rm -rf ' . escapeshellarg($this->dir));
    }

    private function upload(): string
    {
        $path = $this->web . '/wizardsetupdraco-' . substr(bin2hex(random_bytes(10)), 0, 20) . '.php';
        file_put_contents($path, WizardFiles::ticket($this->secretKey, '2026-12-08'));

        return $path;
    }

    /** @param array<string, string> $post @param array<string, string> $server @return array{status: int, headers: list<string>, body: string}|null */
    private function call(string $method = 'GET', array $post = [], string $cookie = '', array $server = [], ?int $now = null, ?string $script = null): ?array
    {
        $server += [
            'SCRIPT_FILENAME' => $script ?? $this->ticket, 'REQUEST_METHOD' => $method, 'HTTPS' => 'on',
            'HTTP_HOST' => self::HOST, 'REMOTE_ADDR' => self::IP,
        ];
        $host = new ServerHost(Config::forHost(self::HOST), $this->udir);

        return (new Wizard($host, $server, $post, $cookie !== '' ? [Wizard::COOKIE => $cookie] : [], $now ?? $this->now))->handle();
    }

    private static function field(string $html, string $name): string
    {
        return preg_match('/name="' . preg_quote($name, '/') . '" value="([^"]*)"/', $html, $m) === 1 ? html_entity_decode($m[1]) : '';
    }

    /** @param array{headers: list<string>} $r */
    private static function cookieOf(array $r): string
    {
        foreach ($r['headers'] as $h) {
            if (preg_match('/^Set-Cookie: ' . preg_quote(Wizard::COOKIE, '/') . '=([a-f0-9]+);/', $h, $m) === 1) {
                return $m[1];
            }
        }

        return '';
    }

    /** Start and claim. @return array{0: string, 1: string} cookie, csrf */
    private function claim(): array
    {
        $r = $this->call();
        $this->assertSame(200, $r['status']);
        $r = $this->call('POST', ['draco_start' => self::field($r['body'], 'draco_start')]);
        $cookie = self::cookieOf($r);
        $this->assertNotSame('', $cookie, 'the first to press Start gets the cookie');

        return [$cookie, self::field($r['body'], 'draco_csrf')];
    }

    /** @return array<string, string> */
    private static function settings(string $csrf, array $over = []): array
    {
        return $over + [
            'draco_csrf' => $csrf, 'draco_action' => 'settings', 'waf_mode' => 'log', 'pace_mode' => 'log', 'admin_ips' => self::IP,
            'lang' => 'es', 'email1' => 'a@example.test', 'email2' => 'b@example.test', 'email3' => 'c@example.test',
        ];
    }

    /** The codes and the zip of the queued mail, by address. @return array<string, array{code: string, zip: string}> */
    private function mail(): array
    {
        $out = [];
        foreach (glob($this->udir . '/outbox/*.json') ?: [] as $f) {
            $m = json_decode((string) file_get_contents($f), true);
            preg_match('/(\d{6})/', $m['body'], $c);
            $out[$m['to']] = ['code' => $c[1], 'zip' => base64_decode($m['files'][0]['data'])];
            unlink($f);
        }

        return $out;
    }

    private static function unzip(string $zip): string
    {
        // Stored, one file: the data sits after the local header and the name.
        $nameLen = unpack('v', substr($zip, 26, 2))[1];
        $size = unpack('V', substr($zip, 22, 4))[1];
        self::assertSame(crc32(substr($zip, 30 + $nameLen, $size)), unpack('V', substr($zip, 14, 4))[1], 'CRC');

        return substr($zip, 30 + $nameLen, $size);
    }

    /** A full first set-up up to «Save and close». @return array{cookie: string, csrf: string, key: string} */
    private function firstRun(): array
    {
        [$cookie, $csrf] = $this->claim();
        $r = $this->call('POST', self::settings($csrf), $cookie);
        $this->assertStringContainsString('name="code3"', $r['body']);
        $mail = $this->mail();
        $this->assertCount(3, $mail, 'one mail to each address');
        $r = $this->call('POST', ['draco_csrf' => self::field($r['body'], 'draco_csrf'), 'draco_action' => 'codes',
            'code1' => $mail['a@example.test']['code'], 'code2' => $mail['b@example.test']['code'], 'code3' => $mail['c@example.test']['code']], $cookie);
        $this->assertStringContainsString('http-equiv="refresh"', $r['body'], 'waits for root');

        return ['cookie' => $cookie, 'csrf' => '', 'key' => WizardFiles::keyIn(self::unzip($mail['a@example.test']['zip']))];
    }

    private function root(?callable $probe = null): array
    {
        return WizardRoot::run($this->base, $this->now, $probe ?? static fn (): string => 'sqli', false);
    }

    // 1
    public function test_a_first_set_up_from_start_to_close(): void
    {
        $run = $this->firstRun();
        $this->assertSame(43, strlen($run['key']), 'the zip holds draco-llave.php with the key');
        $this->assertSame(['applied' => 1, 'failed' => 0, 'swept' => 0], $this->root());
        $s = Config::forHost(self::HOST);
        $this->assertSame('log', $s['waf_mode']);
        $this->assertSame('log', $s['pace_mode']);
        $this->assertSame('a@example.test, b@example.test, c@example.test', $s['notify']);
        $this->assertStringContainsString('[site:' . self::HOST . ']', (string) file_get_contents($this->dir . '/draco.ini'));
        $print = (string) file_get_contents($this->web . '/' . WizardFiles::FINGERPRINT);
        $this->assertTrue(WizardFiles::matches($run['key'], WizardFiles::hashIn($print), (new ServerHost([], $this->udir))->secret()));
        $this->assertStringNotContainsString($run['key'], $print, 'only the fingerprint stays on the server');

        $r = $this->call('GET', [], $run['cookie']);
        $this->assertStringContainsString('Hecho', $r['body'] . '');
        $this->assertFileDoesNotExist($this->ticket, 'Save and close deletes the ticket');
        $this->assertSame(Wizard::gone(), $this->call('GET', [], $run['cookie']) ?? Wizard::gone());
        $this->assertSame(1, $this->root()['swept'], 'root clears the state');
        $this->assertSame([], glob($this->udir . '/wizard/*.json'));
    }

    // 2
    public function test_two_codes_of_three_save_nothing(): void
    {
        [$cookie, $csrf] = $this->claim();
        $r = $this->call('POST', self::settings($csrf), $cookie);
        $mail = $this->mail();
        $r = $this->call('POST', ['draco_csrf' => self::field($r['body'], 'draco_csrf'), 'draco_action' => 'codes',
            'code1' => $mail['a@example.test']['code'], 'code2' => $mail['b@example.test']['code'], 'code3' => '000000'], $cookie);
        $this->assertStringContainsString('class="err"', $r['body']);
        $this->assertSame([], glob($this->udir . '/wizard/req-*-apply.json'), 'nothing for root to apply');
        $this->root();
        $this->assertArrayNotHasKey(self::HOST, Config::load());
    }

    // 3
    public function test_a_second_browser_gets_404(): void
    {
        $r = $this->call();
        $nonce = self::field($r['body'], 'draco_start');
        $this->assertNotSame('', self::cookieOf($this->call('POST', ['draco_start' => $nonce])));
        $this->assertSame(404, $this->call('POST', ['draco_start' => $nonce])['status'], 'Start pressed again elsewhere');
        $this->assertSame(404, $this->call('GET', [], str_repeat('a', 64))['status'], 'another cookie');
        $this->assertSame(404, $this->call()['status'], 'no cookie');
    }

    public function test_the_session_is_tied_to_the_address(): void
    {
        [$cookie] = $this->claim();
        $this->assertSame(200, $this->call('GET', [], $cookie)['status']);
        $this->assertSame(404, $this->call('GET', [], $cookie, ['REMOTE_ADDR' => '198.51.100.4'])['status']);
    }

    // 4 and 6
    public function test_again_with_the_key_and_afresh_without_the_fingerprint(): void
    {
        $run = $this->firstRun();
        $this->root();
        $this->call('GET', [], $run['cookie']);
        $this->root();

        $this->ticket = $this->upload();
        file_put_contents($this->web . '/' . WizardFiles::KEY, WizardFiles::keyFile(self::HOST, $run['key']));
        $r = $this->call();
        $this->assertSame(200, $r['status']);
        $this->assertStringContainsString('Your key is right', $r['body']);
        [$cookie, $csrf] = [self::cookieOf($r2 = $this->call('POST', ['draco_start' => self::field($r['body'], 'draco_start')])), self::field($r2['body'], 'draco_csrf')];
        $this->assertStringContainsString('value="a@example.test"', $r2['body'], 'the form starts from the settings now');
        $r = $this->call('POST', self::settings($csrf, ['waf_mode' => 'block']), $cookie);
        $mail = $this->mail();
        $this->assertSame($run['key'], WizardFiles::keyIn(self::unzip($mail['a@example.test']['zip'])), 'the same key goes again');
        $this->call('POST', ['draco_csrf' => self::field($r['body'], 'draco_csrf'), 'draco_action' => 'codes',
            'code1' => $mail['a@example.test']['code'], 'code2' => $mail['b@example.test']['code'], 'code3' => $mail['c@example.test']['code']], $cookie);
        $this->assertSame(1, $this->root()['applied']);
        $this->assertSame('block', Config::forHost(self::HOST)['waf_mode']);
        $this->call('GET', [], $cookie);
        $this->assertFileDoesNotExist($this->ticket);
        $this->assertFileDoesNotExist($this->web . '/' . WizardFiles::KEY, 'the key does not stay on the server');

        // 6: the key is lost; deleting the fingerprint starts afresh.
        unlink($this->web . '/' . WizardFiles::FINGERPRINT);
        $this->ticket = $this->upload();
        $r = $this->call();
        $this->assertSame(200, $r['status'], 'no key needed any more');
        $this->assertStringContainsString('Whoever presses', $r['body'], 'a first set-up again');
        $this->assertStringNotContainsString('Your key is right', $r['body']);
    }

    public function test_root_never_takes_the_key_uploaded_for_the_next_set_up(): void
    {
        $run = $this->firstRun();
        $this->root();
        $this->call('GET', [], $run['cookie']);
        // The owner uploads the key and a new ticket before root clears the old, closed set-up.
        $this->ticket = $this->upload();
        file_put_contents($this->web . '/' . WizardFiles::KEY, WizardFiles::keyFile(self::HOST, $run['key']));
        $this->assertSame(1, $this->root()['swept']);
        $this->assertFileExists($this->web . '/' . WizardFiles::KEY, 'not yet opened: kept');
        $r = $this->call();
        $this->assertStringContainsString('Your key is right', $r['body']);
        $this->call('POST', ['draco_start' => self::field($r['body'], 'draco_start')]);
        $this->root();
        $this->assertFileExists($this->web . '/' . WizardFiles::KEY, 'open: kept');
    }

    // 5
    public function test_a_wrong_or_missing_key_five_times_deletes_the_ticket(): void
    {
        file_put_contents($this->web . '/' . WizardFiles::FINGERPRINT, WizardFiles::fingerprintFile(self::HOST, WizardFiles::hash(WizardFiles::newKey(), 'x')));
        $this->assertSame(404, $this->call()['status'], 'no key');
        file_put_contents($this->web . '/' . WizardFiles::KEY, WizardFiles::keyFile(self::HOST, WizardFiles::newKey()));
        for ($i = 2; $i <= 4; $i++) {
            $this->assertSame(404, $this->call()['status']);
            $this->assertFileExists($this->ticket);
        }
        $this->assertSame(404, $this->call()['status']);
        $this->assertFileDoesNotExist($this->ticket, 'the fifth wrong attempt');
        $this->assertFileDoesNotExist($this->web . '/' . WizardFiles::KEY);
    }

    // 7
    public function test_it_expires_idle_or_after_an_hour(): void
    {
        [$cookie] = $this->claim();
        $this->assertSame(404, $this->call('GET', [], $cookie, [], $this->now + Wizard::IDLE + 1)['status']);
        $this->assertFileDoesNotExist($this->ticket);

        $this->ticket = $this->upload();
        $this->assertSame(404, $this->call('GET', [], '', [], $this->now + Wizard::MAX + 1)['status'], 'a ticket opened for the first time an hour after it was uploaded');
        $this->assertFileDoesNotExist($this->ticket);

        $this->ticket = $this->upload();
        [$cookie] = $this->claim();
        for ($t = 600; $t <= Wizard::MAX; $t += 600) {
            $this->call('GET', [], $cookie, [], $this->now + $t);
        }
        $this->assertSame(404, $this->call('GET', [], $cookie, [], $this->now + Wizard::MAX + 1)['status'], 'one hour at most, even in use');
    }

    public function test_root_removes_an_expired_ticket_nobody_opened_again(): void
    {
        $this->claim();
        $this->assertSame(1, WizardRoot::run($this->base, $this->now + Wizard::IDLE + 1, null, false)['swept']);
        $this->assertFileDoesNotExist($this->ticket);
    }

    // 8
    public function test_an_unsigned_or_changed_ticket_never_runs(): void
    {
        file_put_contents($this->ticket, str_replace('exit;', 'echo "hi";', (string) file_get_contents($this->ticket)));
        $this->assertSame(404, $this->call()['status']);
        $this->assertFileDoesNotExist($this->ticket, 'and goes away');

        $this->ticket = $this->upload();
        WizardFiles::useKeyForTests(base64_encode(sodium_crypto_sign_publickey(sodium_crypto_sign_keypair())));
        $this->assertSame(404, $this->call()['status'], 'signed by another key');
    }

    public function test_line_ends_changed_by_an_ftp_upload_still_check(): void
    {
        file_put_contents($this->ticket, str_replace("\n", "\r\n", (string) file_get_contents($this->ticket)));
        $this->assertSame(200, $this->call()['status']);
    }

    // 9
    public function test_the_key_and_the_fingerprint_answer_nothing(): void
    {
        foreach ([WizardFiles::KEY, WizardFiles::FINGERPRINT] as $name) {
            $r = $this->call('GET', [], '', [], null, $this->web . '/' . $name);
            $this->assertSame(404, $r['status']);
            $this->assertSame('', $r['body']);
        }
        $this->assertNull($this->call('GET', [], '', [], null, $this->web . '/index.php'), 'any other page is not the set-up\'s');
        $this->assertNull($this->call('GET', [], '', [], null, $this->web . '/WIZARDSETUPDRACO-abcdefghijklmnop.php'));
        $this->assertNull($this->call('GET', [], '', [], null, $this->web . '/wizardsetupdraco-short.php'), 'too short a suffix');
    }

    // 10
    public function test_root_keeps_a_site_with_its_php_user_and_writes_only_the_set_ups_keys(): void
    {
        $this->firstRun();
        $sites = [self::HOST => ['uid' => 999999, 'dir' => '/elsewhere', 'hash' => 'x', 'at' => 0]];
        WizardRoot::saveSites($this->base, $sites);
        $this->assertSame(['applied' => 0, 'failed' => 1, 'swept' => 0], $this->root());
        $this->assertArrayNotHasKey(self::HOST, Config::load(), 'nothing written');
        $status = json_decode((string) file_get_contents(glob($this->udir . '/wizard/*.status.json')[0]), true);
        $this->assertStringContainsString('another PHP user', $status['message']);
    }

    public function test_root_refuses_a_request_not_signed_by_the_folder_or_with_odd_values(): void
    {
        $this->firstRun();
        $file = glob($this->udir . '/wizard/req-*-apply.json')[0];
        $req = json_decode((string) file_get_contents($file), true);
        $req['settings']['waf_mode'] = 'off';
        $req['settings']['proxy_header'] = 'xff';
        file_put_contents($file, json_encode($req));
        $this->assertSame(0, $this->root()['applied'], 'changed after signing');

        $req['settings']['waf_mode'] = 'evil';
        $req['mac'] = Wizard::mac($req, (new ServerHost([], $this->udir))->secret());
        file_put_contents($file, json_encode($req));
        $this->assertSame(1, $this->root()['failed'], 'a value the set-up never sends');

        $req['settings']['waf_mode'] = 'log';
        $req['mac'] = Wizard::mac($req, (new ServerHost([], $this->udir))->secret());
        file_put_contents($file, json_encode($req));
        $this->assertSame(1, $this->root()['applied']);
        $this->assertArrayNotHasKey('proxy_header', Config::load()[self::HOST], 'only the set-up\'s own keys');
    }

    // 11
    public function test_csrf_another_origin_and_an_old_form_are_refused(): void
    {
        [$cookie, $csrf] = $this->claim();
        $this->assertSame(404, $this->call('POST', self::settings('0123'), $cookie)['status']);
        $this->assertSame(404, $this->call('POST', self::settings($csrf), $cookie, ['HTTP_ORIGIN' => 'https://evil.example'])['status']);
        $r = $this->call('POST', self::settings($csrf), $cookie);
        $this->assertSame(200, $r['status']);
        $this->assertSame(404, $this->call('POST', self::settings($csrf), $cookie)['status'], 'the same form sent again');
    }

    // 12
    public function test_everything_starts_in_log(): void
    {
        [$cookie] = $this->claim();
        $body = $this->call('GET', [], $cookie)['body'];
        $this->assertStringContainsString('name="waf_mode" value="log" checked', $body);
        $this->assertStringContainsString('name="pace_mode" value="log" checked', $body);
        $this->assertStringNotContainsString('value="block" checked', $body);
        $this->assertStringContainsString(self::IP, $body, 'the owner\'s own address is never blocked');
    }

    // 13
    public function test_plain_http_gets_404_and_leaves_nothing(): void
    {
        $r = $this->call('GET', [], '', ['HTTPS' => 'off']);
        $this->assertSame(404, $r['status']);
        $this->assertSame('', $r['body']);
        $this->assertSame(404, $this->call('GET', [], '', ['HTTPS' => ''])['status']);
        $this->assertDirectoryDoesNotExist($this->udir . '/wizard');
    }

    // 14
    public function test_x_forwarded_proto_counts_only_from_a_declared_proxy(): void
    {
        $proxied = ['HTTPS' => '', 'HTTP_X_FORWARDED_PROTO' => 'https', 'HTTP_X_FORWARDED_FOR' => self::IP];
        $this->assertSame(404, $this->call('GET', [], '', $proxied + ['REMOTE_ADDR' => '127.0.0.1'])['status'], 'no proxy in draco.ini');
        Config::set('proxy_header', 'xff');
        $this->assertSame(404, $this->call('GET', [], '', $proxied + ['REMOTE_ADDR' => '198.51.100.7'])['status'], 'not from a trusted proxy');
        $this->assertSame(200, $this->call('GET', [], '', $proxied + ['REMOTE_ADDR' => '127.0.0.1'])['status'], 'through the local proxy');
        $this->assertSame(404, $this->call('GET', [], '', ['HTTPS' => '', 'HTTP_X_FORWARDED_PROTO' => 'http', 'HTTP_X_FORWARDED_FOR' => self::IP, 'REMOTE_ADDR' => '127.0.0.1'])['status']);
    }

    public function test_pages_never_leak_their_address(): void
    {
        $r = $this->call();
        $headers = implode("\n", $r['headers']);
        $this->assertStringContainsString('Referrer-Policy: same-origin', $headers);
        $this->assertStringNotContainsString('no-referrer', $headers, 'browsers would send Origin: null on the forms of the page');
        $this->assertStringContainsString("default-src 'none'", $headers);
        $this->assertStringNotContainsString('<script', $r['body']);
        [$cookie] = $this->claim();
        $this->assertNotSame('', $cookie);
    }

    public function test_the_cookie_is_secure_httponly_strict(): void
    {
        $r = $this->call();
        $r = $this->call('POST', ['draco_start' => self::field($r['body'], 'draco_start')]);
        $set = implode("\n", array_filter($r['headers'], static fn (string $h): bool => str_starts_with($h, 'Set-Cookie')));
        $this->assertStringContainsString('Secure; HttpOnly; SameSite=Strict', $set);
        $this->assertStringContainsString('__Host-', $set);
    }

    public function test_zip_opens_with_unzip(): void
    {
        $zip = WizardFiles::zip(WizardFiles::KEY, 'hello', $this->now);
        $this->assertSame('hello', self::unzip($zip));
        if (!is_executable('/usr/bin/unzip')) {
            return;
        }
        file_put_contents($this->dir . '/k.zip', $zip);
        exec('/usr/bin/unzip -p ' . escapeshellarg($this->dir . '/k.zip') . ' ' . WizardFiles::KEY . ' 2>&1', $out, $code);
        $this->assertSame(0, $code, implode("\n", $out));
        $this->assertSame('hello', implode("\n", $out));
    }

    public function test_smtp_message_with_an_attachment(): void
    {
        $msg = Smtp::message('a@example.test', '', ['b@example.test'], 'S', 'Hola', '', 0, [['name' => 'draco-llave.zip', 'type' => 'application/zip', 'data' => 'PK']]);
        $this->assertStringContainsString('Content-Type: multipart/mixed; boundary=', $msg);
        $this->assertStringContainsString('Content-Disposition: attachment; filename="draco-llave.zip"', $msg);
        $this->assertStringContainsString(base64_encode('Hola'), $msg);
        $this->assertStringContainsString(base64_encode('PK'), $msg);
        $this->assertStringNotContainsString('multipart', Smtp::message('a@example.test', '', ['b@example.test'], 'S', 'b', '', 0), 'plain text as before');
    }

    public function test_key_and_fingerprint_files(): void
    {
        $key = WizardFiles::newKey();
        $this->assertSame($key, WizardFiles::keyIn(WizardFiles::keyFile(self::HOST, $key)));
        $this->assertSame($key, WizardFiles::keyIn(str_replace("\n", "\r\n", WizardFiles::keyFile(self::HOST, $key))));
        $this->assertSame('', WizardFiles::keyIn('<?php echo 1;'));
        $hash = WizardFiles::hash($key, 's');
        $this->assertSame($hash, WizardFiles::hashIn(WizardFiles::fingerprintFile(self::HOST, $hash)));
        $this->assertTrue(WizardFiles::matches($key, $hash, 's'));
        $this->assertFalse(WizardFiles::matches(WizardFiles::newKey(), $hash, 's'));
        $this->assertFalse(WizardFiles::matches('', $hash, 's'));
        foreach ([WizardFiles::keyFile(self::HOST, $key), WizardFiles::fingerprintFile(self::HOST, $hash), WizardFiles::ticket($this->secretKey, '2026-12-08')] as $php) {
            $this->assertStringStartsWith("<?php\n", $php);
            $this->assertStringContainsString("http_response_code(404);\nexit;\n", $php, 'answers nothing if the web runs it');
        }
    }

    public function test_notify_with_three_addresses_queues_three(): void
    {
        $host = new ServerHost(['notify' => 'a@example.test, b@example.test, c@example.test', 'smtp_host' => 'smtp.example.test'], $this->udir);
        $host->notifyOwner('S', 'B');
        $this->assertCount(3, glob($this->udir . '/outbox/*.json') ?: []);
    }
}
