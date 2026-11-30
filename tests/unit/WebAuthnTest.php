<?php
declare(strict_types=1);

namespace Tests\Unit;

use DracoInsomnis\Core\Cbor;
use DracoInsomnis\Core\CborBytes;
use DracoInsomnis\Core\CoseKey;
use DracoInsomnis\Core\WebAuthn;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/FakeAuthenticator.php';

/** Passkeys (docs/adr/0009): the CBOR reader, COSE keys, and every check of registration and login. */
final class WebAuthnTest extends TestCase
{
    private const RP = 'example.com';
    private const ORIGIN = 'https://example.com';

    private function wa(bool $uv = false): WebAuthn
    {
        return new WebAuthn(self::RP, [self::ORIGIN, 'https://www.example.com/'], $uv);
    }

    public function test_cbor_reads_what_webauthn_sends(): void
    {
        $this->assertSame(0, Cbor::decode("\x00"));
        $this->assertSame(23, Cbor::decode("\x17"));
        $this->assertSame(500, Cbor::decode("\x19\x01\xf4"));
        $this->assertSame(-7, Cbor::decode("\x26"));
        $this->assertSame(-257, Cbor::decode("\x39\x01\x00"));
        $this->assertSame('none', Cbor::decode("\x64none"));
        $b = Cbor::decode("\x43\x01\x02\x03");
        $this->assertInstanceOf(CborBytes::class, $b);
        $this->assertSame("\x01\x02\x03", $b->value);
        $this->assertSame([1, [2, 3]], Cbor::decode("\x82\x01\x82\x02\x03"));
        $this->assertSame(['a' => 1, -1 => true, 2 => null], Cbor::decode("\xa3\x61a\x01\x20\xf5\x02\xf6"));
        $this->assertSame([1, 2], Cbor::decode("\x9f\x01\x02\xff"), 'indefinite array');
        $this->assertSame('ab', Cbor::decode("\x7f\x61a\x61b\xff"), 'indefinite text');
        $this->assertSame(1.5, Cbor::decode("\xf9\x3e\x00"), 'half float');
        $this->assertSame(1, Cbor::decode("\xc2\x01"), 'a tag: its value');
        [$v, $used] = Cbor::decodeFirst("\x01\x02\x03", 1);
        $this->assertSame([2, 1], [$v, $used]);
        foreach (["", "\x18", "\x43\x01", "\x82\x01", "\x01\x02", "\xa1\x80\x01", "\x9f\x01", str_repeat("\x81", 40) . "\x00"] as $bad) {
            try {
                Cbor::decode($bad);
                $this->fail('accepted ' . bin2hex($bad));
            } catch (\InvalidArgumentException $e) {
                $this->addToAssertionCount(1);
            }
        }
    }

    public function test_base64url(): void
    {
        $this->assertSame('-_8', WebAuthn::b64u("\xfb\xff"));
        $this->assertSame("\xfb\xff", WebAuthn::unb64u('-_8'));
        $this->assertSame("\xfb\xff", WebAuthn::unb64u('-_8='));
        $this->assertNull(WebAuthn::unb64u('a+b'));
        $this->assertSame('https://example.com:8443', WebAuthn::originOf('https://Example.com:8443/wp/'));
        $this->assertSame('', WebAuthn::originOf('example.com'));
    }

    public function test_options_for_the_browser(): void
    {
        $o = $this->wa(true)->creationOptions('abc', 'h4ndle', 'ana', 'Ana', 'My site', ['id1']);
        $this->assertSame(['id' => self::RP, 'name' => 'My site'], $o['rp']);
        $this->assertSame([-7, -8, -257], array_column($o['pubKeyCredParams'], 'alg'));
        $this->assertSame('none', $o['attestation']);
        $this->assertSame('required', $o['authenticatorSelection']['residentKey']);
        $this->assertSame('required', $o['authenticatorSelection']['userVerification']);
        $this->assertSame([['type' => 'public-key', 'id' => 'id1']], $o['excludeCredentials']);
        $r = $this->wa()->requestOptions('abc');
        $this->assertSame([], $r['allowCredentials']);
        $this->assertSame('preferred', $r['userVerification']);
        $this->assertSame(43, strlen(WebAuthn::challenge()));
    }

    /** @return list<array{0: int}> */
    public static function algorithms(): array
    {
        return [[-7], [-257], [-8]];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('algorithms')]
    public function test_register_then_log_in(int $alg): void
    {
        $a = new FakeAuthenticator($alg);
        $ch = WebAuthn::challenge();
        [$client, $att] = $a->create($ch, self::ORIGIN, self::RP);
        $r = $this->wa()->register($client, $att, $ch);
        $this->assertSame('ok', $r['result']);
        $this->assertSame($a->idB64(), $r['id']);
        $this->assertSame($alg, $r['alg']);
        $this->assertTrue($r['uv']);
        $this->assertSame('11111111111111111111111111111111', $r['aaguid']);
        $this->assertNotNull(CoseKey::fromCbor((string) WebAuthn::unb64u($r['key'])));

        $ch2 = WebAuthn::challenge();
        [$c2, $auth, $sig] = $a->get($ch2, 'https://www.example.com', self::RP);
        $ok = $this->wa()->assert($c2, $auth, $sig, $ch2, $r['key'], 0);
        $this->assertSame('ok', $ok['result'], 'the second origin works too');
        $this->assertSame(0, $ok['count']);
    }

    public function test_each_registration_check(): void
    {
        $a = new FakeAuthenticator();
        $ch = WebAuthn::challenge();
        $wa = $this->wa();
        [$client, $att] = $a->create($ch, self::ORIGIN, self::RP);
        $this->assertSame('bad_challenge', $wa->register($client, $att, WebAuthn::challenge())['result']);
        $this->assertSame('bad_challenge', $wa->register($client, $att, '')['result']);
        $this->assertSame('bad_type', $wa->register(FakeAuthenticator::clientData('webauthn.get', $ch, self::ORIGIN), $att, $ch)['result']);
        $this->assertSame('bad_origin', $wa->register(FakeAuthenticator::clientData('webauthn.create', $ch, 'https://evil.example'), $att, $ch)['result']);
        $this->assertSame('bad_origin', $wa->register(FakeAuthenticator::clientData('webauthn.create', $ch, self::ORIGIN, true), $att, $ch)['result'], 'inside another site\'s frame');
        $this->assertSame('bad_data', $wa->register('{', $att, $ch)['result']);
        $this->assertSame('bad_data', $wa->register($client, "\xa0", $ch)['result']);
        $this->assertSame('bad_data', $wa->register($client, 'garbage', $ch)['result']);
        [, $other] = $a->create($ch, self::ORIGIN, 'evil.example');
        $this->assertSame('bad_rp', $wa->register($client, $other, $ch)['result']);
        [, $absent] = $a->create($ch, self::ORIGIN, self::RP, 0x04);
        $this->assertSame('not_present', $wa->register($client, $absent, $ch)['result']);
        [, $unverified] = $a->create($ch, self::ORIGIN, self::RP, 0x01);
        $this->assertSame('ok', $wa->register($client, $unverified, $ch)['result']);
        $this->assertSame('not_verified', $this->wa(true)->register($client, $unverified, $ch)['result']);
        // A key Draco does not take: P-256 marked with another algorithm.
        $bad = FakeAuthenticator::cbor(['fmt' => 'none', 'attStmt' => [], 'authData' => FakeAuthenticator::bytes(
            hash('sha256', self::RP, true) . "\x45\x00\x00\x00\x00" . str_repeat("\0", 16) . pack('n', 16) . str_repeat('i', 16)
            . FakeAuthenticator::cbor([1 => 2, 3 => -36, -1 => 1, -2 => FakeAuthenticator::bytes(str_repeat('x', 32)), -3 => FakeAuthenticator::bytes(str_repeat('y', 32))])
        )]);
        $this->assertSame('bad_key', $wa->register($client, $bad, $ch)['result']);
        // A point that is not on the curve.
        $off = FakeAuthenticator::cbor(['fmt' => 'none', 'attStmt' => [], 'authData' => FakeAuthenticator::bytes(
            hash('sha256', self::RP, true) . "\x45\x00\x00\x00\x00" . str_repeat("\0", 16) . pack('n', 16) . str_repeat('i', 16)
            . FakeAuthenticator::cbor([1 => 2, 3 => -7, -1 => 1, -2 => FakeAuthenticator::bytes(str_repeat("\x01", 32)), -3 => FakeAuthenticator::bytes(str_repeat("\x02", 32))])
        )]);
        $this->assertSame('bad_key', $wa->register($client, $off, $ch)['result']);
    }

    public function test_what_chromium_really_sends(): void
    {
        $f = json_decode((string) file_get_contents(__DIR__ . '/../fixtures/webauthn-chromium.json'), true);
        $wa = new WebAuthn($f['rpId'], [$f['origin']], true);
        $u = static fn (string $s): string => (string) WebAuthn::unb64u($s);
        $r = $wa->register($u($f['create']['clientDataJSON']), $u($f['create']['attestationObject']), $f['challengeCreate']);
        $this->assertSame('ok', $r['result']);
        $this->assertSame($f['id'], $r['id']);
        $this->assertSame(-7, $r['alg']);
        $this->assertTrue($r['uv']);
        $this->assertSame($f['id'], $f['get']['id'], 'logging in without a password found the same passkey');
        $this->assertSame($f['userHandle'], $f['get']['userHandle'], 'and gave back the person\'s handle');
        $g = $wa->assert($u($f['get']['clientDataJSON']), $u($f['get']['authenticatorData']), $u($f['get']['signature']), $f['challengeGet'], $r['key'], $r['count']);
        $this->assertSame('ok', $g['result']);
        $this->assertGreaterThan($r['count'], $g['count'], 'Chromium\'s virtual authenticator counts');
        $this->assertSame('bad_origin', (new WebAuthn($f['rpId'], ['https://localhost'], true))->register($u($f['create']['clientDataJSON']), $u($f['create']['attestationObject']), $f['challengeCreate'])['result']);
    }

    public function test_each_login_check(): void
    {
        $a = new FakeAuthenticator();
        $a->count = 5;
        $ch = WebAuthn::challenge();
        $wa = $this->wa();
        [$client, $att] = $a->create($ch, self::ORIGIN, self::RP);
        $key = $wa->register($client, $att, $ch)['key'];

        $ch = WebAuthn::challenge();
        [$c, $auth, $sig] = $a->get($ch, self::ORIGIN, self::RP);
        $this->assertSame(['ok', 6], [($r = $wa->assert($c, $auth, $sig, $ch, $key, 5))['result'], $r['count']]);
        $this->assertSame('counter', $wa->assert($c, $auth, $sig, $ch, $key, 6)['result'], 'the same counter again: a copied key');
        $this->assertSame('counter', $wa->assert($c, $auth, $sig, $ch, $key, 9)['result']);
        $this->assertSame('bad_challenge', $wa->assert($c, $auth, $sig, WebAuthn::challenge(), $key, 5)['result']);
        $this->assertSame('bad_signature', $wa->assert($c, $auth, $sig ^ str_repeat("\x01", strlen($sig)), $ch, $key, 5)['result']);
        $this->assertSame('bad_signature', $wa->assert($c, $auth, $sig, $ch, (new FakeAuthenticator())->registered(), 5)['result'], 'another passkey\'s key');
        $this->assertSame('bad_type', $wa->assert(FakeAuthenticator::clientData('webauthn.create', $ch, self::ORIGIN), $auth, $sig, $ch, $key, 5)['result']);
        $this->assertSame('bad_key', $wa->assert($c, $auth, $sig, $ch, 'not-a-key', 5)['result']);
        [$c2, $auth2, $sig2] = $a->get($ch, self::ORIGIN, self::RP, 0x01);
        $this->assertSame('not_verified', $this->wa(true)->assert($c2, $auth2, $sig2, $ch, $key, 5)['result']);
        [$c3, $auth3, $sig3] = $a->get($ch, self::ORIGIN, 'other.example');
        $this->assertSame('bad_rp', $wa->assert($c3, $auth3, $sig3, $ch, $key, 5)['result']);
        // Synced passkeys keep the counter at 0: always accepted.
        $s = new FakeAuthenticator();
        [$cl, $at] = $s->create($ch, self::ORIGIN, self::RP);
        $sk = $wa->register($cl, $at, $ch)['key'];
        [$c4, $auth4, $sig4] = $s->get($ch, self::ORIGIN, self::RP);
        $this->assertSame('ok', $wa->assert($c4, $auth4, $sig4, $ch, $sk, 0)['result']);
    }
}
