<?php
declare(strict_types=1);

namespace Tests\Unit;

use DracoInsomnis\Login\BackupCodes;
use DracoInsomnis\Login\Totp;
use PHPUnit\Framework\TestCase;

/** Authenticator app and backup codes (docs/adr/0003), against the RFCs' own test vectors. */
final class LoginTotpTest extends TestCase
{
    private const KEY = '12345678901234567890';

    public function test_rfc4226_hotp_vectors(): void
    {
        $want = ['755224', '287082', '359152', '969429', '338314', '254676', '287922', '162583', '399871', '520489'];
        foreach ($want as $counter => $code) {
            $this->assertSame($code, Totp::hotp(self::KEY, $counter), "counter $counter");
        }
    }

    public function test_rfc6238_totp_sha1_vectors(): void
    {
        $want = [59 => '94287082', 1111111109 => '07081804', 1111111111 => '14050471', 1234567890 => '89005924', 2000000000 => '69279037', 20000000000 => '65353130'];
        foreach ($want as $time => $code) {
            $this->assertSame($code, Totp::code(self::KEY, $time, 8), "T=$time");
        }
        $this->assertSame('287082', Totp::code(self::KEY, 59), 'six digits are the last six');
    }

    public function test_rfc4648_base32(): void
    {
        foreach (['' => '', 'f' => 'MY', 'fo' => 'MZXQ', 'foo' => 'MZXW6', 'foob' => 'MZXW6YQ', 'fooba' => 'MZXW6YTB', 'foobar' => 'MZXW6YTBOI'] as $bin => $b32) {
            $this->assertSame($b32, Totp::base32Encode((string) $bin), (string) $bin);
            if ($b32 !== '') {
                $this->assertSame((string) $bin, Totp::base32Decode($b32));
            }
        }
        $this->assertSame(self::KEY, Totp::base32Decode('gezd gnbv-gy3t qojq gezd gnbv gy3t qojq'), 'spaces, dashes and case do not matter');
        $this->assertNull(Totp::base32Decode('MZXW1'), '1 is not Base32');
        $this->assertNull(Totp::base32Decode(''));
        $s = Totp::newSecret();
        $this->assertSame(32, strlen($s), '160 bits');
        $this->assertSame(20, strlen((string) Totp::base32Decode($s)));
    }

    public function test_verify_accepts_one_step_either_side_and_never_the_same_step_twice(): void
    {
        $t = 1111111111;
        $now = Totp::step($t);
        $this->assertSame($now, Totp::verify(self::KEY, Totp::code(self::KEY, $t), $t));
        $this->assertSame($now - 1, Totp::verify(self::KEY, Totp::code(self::KEY, $t - 30), $t), 'clock 30 s behind');
        $this->assertSame($now + 1, Totp::verify(self::KEY, Totp::code(self::KEY, $t + 30), $t), 'clock 30 s ahead');
        $this->assertNull(Totp::verify(self::KEY, Totp::code(self::KEY, $t - 90), $t), 'too old');
        $this->assertNull(Totp::verify(self::KEY, Totp::code(self::KEY, $t), $t, $now), 'the step already used: replay refused');
        $this->assertNull(Totp::verify(self::KEY, Totp::code(self::KEY, $t - 30), $t, $now), 'an older step after a newer one');
        foreach (['', '12345', '1234567', 'abcdef', '12 345'] as $bad) {
            $this->assertNull(Totp::verify(self::KEY, $bad, $t), $bad);
        }
        $this->assertNull(Totp::verify('', '123456', $t));
    }

    public function test_otpauth_uri(): void
    {
        $u = Totp::uri('Mi web · Draco', 'ana@example.com', 'JBSWY3DPEHPK3PXP');
        $this->assertStringStartsWith('otpauth://totp/Mi%20web%20%C2%B7%20Draco:ana%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Mi%20web%20%C2%B7%20Draco', $u);
        $this->assertStringEndsWith('&algorithm=SHA1&digits=6&period=30', $u);
        $this->assertSame('JBSW Y3DP EHPK 3PXP', Totp::grouped('JBSWY3DPEHPK3PXP'));
    }

    public function test_the_bundled_qr_library_is_the_pinned_one(): void
    {
        $root = dirname(__DIR__, 2);
        $this->assertSame(1, preg_match("/QR_SHA256 = '([a-f0-9]{64})'/", (string) file_get_contents($root . '/src/Login/AppScreen.php'), $m));
        $this->assertSame($m[1], hash_file('sha256', $root . '/assets/vendor/qrcode-generator/qrcode.js'), 'qrcode.js changed: check it and update QR_SHA256 on purpose');
        $this->assertStringContainsString('Copyright (c) 2009 Kazuhiko Arase', (string) file_get_contents($root . '/assets/vendor/qrcode-generator/LICENSE'));
    }

    public function test_backup_codes(): void
    {
        $codes = BackupCodes::generate();
        $this->assertCount(10, $codes);
        $this->assertCount(10, array_unique($codes));
        foreach ($codes as $c) {
            $this->assertMatchesRegularExpression('/^[2-9A-HJKMNP-Z]{4}-[2-9A-HJKMNP-Z]{4}$/', $c, 'no 0, O, 1, I or L');
        }
        $key = 'site-salt';
        $hashes = BackupCodes::hashAll($codes, $key);
        $this->assertSame(3, BackupCodes::find(strtolower(str_replace('-', ' ', $codes[3])), $hashes, $key), 'typed in lower case with a space');
        $this->assertNull(BackupCodes::find($codes[3], $hashes, 'another-site'), 'another key');
        $this->assertNull(BackupCodes::find('ABCD-EFGO', $hashes, $key), 'O is never part of a code');
        $this->assertNull(BackupCodes::find('123456', $hashes, $key), 'an app code is not a backup code');
        $this->assertFalse(BackupCodes::looksLikeOne('ABCD-EFG'));
        $this->assertTrue(BackupCodes::looksLikeOne('abcd efgh'));
    }
}
