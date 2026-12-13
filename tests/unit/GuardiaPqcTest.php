<?php
declare(strict_types=1);

namespace Tests\Unit;

use DracoInsomnis\Guardia\Pqc;
use PHPUnit\Framework\TestCase;

/** Quantum readiness (docs/adr/0015), phases 1 and 2: the score, the warnings and the history. */
final class GuardiaPqcTest extends TestCase
{
    private const NOW = 1797120000; // 2026-12-13 00:00 UTC
    private const DAY = 86400;

    /** What the owner's sites show today: TLS 1.3 (X25519MLKEM768, which PHP cannot see), Let's Encrypt ECDSA P-256. */
    private function obs(array $leaf = [], array $over = []): array
    {
        $leaf += [
            'subject' => 'opnv.systems', 'issuer' => 'Let\'s Encrypt E7', 'sig' => 'ecdsa-with-SHA384',
            'key' => 'ec', 'bits' => 256, 'curve' => 'prime256v1',
            'from' => self::NOW - 10 * self::DAY, 'to' => self::NOW + 80 * self::DAY,
        ];

        return $over + ['handshake' => true, 'verified' => true, 'tls' => '1.3', 'chain' => [$leaf]];
    }

    private function codes(array $s): array
    {
        return array_column($s['warnings'], 'value', 'code');
    }

    public function test_the_fleet_today_scores_70_of_70_with_ml_kem_unknown(): void
    {
        $s = Pqc::score($this->obs(), self::NOW);
        $this->assertSame(Pqc::PASS, $s['rows']['tls']['state']);
        $this->assertSame(Pqc::PASS, $s['rows']['key']['state']);
        // Let's Encrypt, 80 of its 90 days left: renewed automatically long before 14 days, so full points.
        $this->assertSame(Pqc::PASS, $s['rows']['validity']['state']);
        $this->assertSame(Pqc::UNKNOWN, $s['rows']['mlkem']['state']);
        $this->assertSame(Pqc::UNKNOWN, $s['rows']['mldsa']['state']);
        $this->assertSame(70, $s['score']);
        $this->assertSame(70, $s['observable']);
        $this->assertSame(80, $s['days']);
        $this->assertSame([], $s['warnings']);
    }

    public function test_ecdsa_is_strong(): void
    {
        $s = Pqc::score($this->obs(['to' => self::NOW + 200 * self::DAY]), self::NOW);
        $this->assertSame(25, $s['rows']['key']['points']);
        $this->assertSame(70, $s['score']);
        $this->assertSame([], $s['warnings']);
    }

    public function test_rsa_2048_is_not_strong_and_warns(): void
    {
        $s = Pqc::score($this->obs(['key' => 'rsa', 'bits' => 2048, 'curve' => '', 'to' => self::NOW + 200 * self::DAY]), self::NOW);
        $this->assertSame(Pqc::FAIL, $s['rows']['key']['state']);
        $this->assertSame(0, $s['rows']['key']['points']);
        $this->assertSame(45, $s['score']);
        $this->assertSame(70, $s['observable']);
        $this->assertSame([Pqc::W_RSA => '2048'], $this->codes($s));
    }

    public function test_rsa_3072_is_strong(): void
    {
        $s = Pqc::score($this->obs(['key' => 'rsa', 'bits' => 3072, 'curve' => '', 'to' => self::NOW + 200 * self::DAY]), self::NOW);
        $this->assertSame(25, $s['rows']['key']['points']);
        $this->assertSame([], $s['warnings']);
        $s = Pqc::score($this->obs(['key' => 'rsa', 'bits' => 4096, 'curve' => '']), self::NOW);
        $this->assertSame(25, $s['rows']['key']['points']);
    }

    public function test_an_unread_key_in_an_observed_certificate_is_zero_not_a_pass(): void
    {
        $s = Pqc::score($this->obs(['key' => '', 'bits' => 0, 'curve' => '']), self::NOW);
        $this->assertSame(Pqc::FAIL, $s['rows']['key']['state']);
        $this->assertSame(70, $s['observable']);
        $this->assertSame([], $s['warnings']);
    }

    public function test_tls_1_3_scores_and_1_2_warns(): void
    {
        $long = ['to' => self::NOW + 200 * self::DAY];
        $this->assertSame(25, Pqc::score($this->obs($long), self::NOW)['rows']['tls']['points']);
        $s = Pqc::score($this->obs($long, ['tls' => '1.2']), self::NOW);
        $this->assertSame(Pqc::FAIL, $s['rows']['tls']['state']);
        $this->assertSame(0, $s['rows']['tls']['points']);
        $this->assertSame(45, $s['score']);
        $this->assertSame([Pqc::W_TLS => '1.2'], $this->codes($s));
        $this->assertSame([Pqc::W_TLS => '1.0'], $this->codes(Pqc::score($this->obs($long, ['tls' => '1.0']), self::NOW)));
    }

    public function test_tls_not_reported_after_a_handshake_is_zero_and_no_warning(): void
    {
        $s = Pqc::score($this->obs(['to' => self::NOW + 200 * self::DAY], ['tls' => '']), self::NOW);
        $this->assertSame(Pqc::FAIL, $s['rows']['tls']['state']);
        $this->assertSame(70, $s['observable']);
        $this->assertSame([], $s['warnings']);
    }

    public function test_protocol_names(): void
    {
        $this->assertSame('1.3', Pqc::tlsVersion('TLSv1.3'));
        $this->assertSame('1.2', Pqc::tlsVersion('TLSv1.2'));
        $this->assertSame('1.0', Pqc::tlsVersion('TLSv1'));
        $this->assertSame('ssl3', Pqc::tlsVersion('SSLv3'));
        $this->assertSame('', Pqc::tlsVersion(''));
        $this->assertSame('', Pqc::tlsVersion('UNKNOWN'));
    }

    public function test_validity_valid_soon_and_expired(): void
    {
        $this->assertSame(14, Pqc::SOON_DAYS);
        $valid = Pqc::score($this->obs(['to' => self::NOW + 14 * self::DAY]), self::NOW);
        $this->assertSame(20, $valid['rows']['validity']['points']);
        $this->assertSame([], $valid['warnings']);

        $soon = Pqc::score($this->obs(['to' => self::NOW + 14 * self::DAY - 1]), self::NOW);
        $this->assertSame(10, $soon['rows']['validity']['points']);
        $this->assertSame([Pqc::W_SOON], array_keys($this->codes($soon)));

        $expired = Pqc::score($this->obs(['to' => self::NOW - self::DAY]), self::NOW);
        $this->assertSame(Pqc::FAIL, $expired['rows']['validity']['state']);
        $this->assertSame(0, $expired['rows']['validity']['points']);
        $this->assertSame(-1, $expired['days']);
        $this->assertSame([Pqc::W_EXPIRED], array_keys($this->codes($expired)));
        $this->assertSame(70, $expired['observable']);
    }

    public function test_15_days_left_is_full_points_without_a_warning(): void
    {
        $s = Pqc::score($this->obs(['to' => self::NOW + 15 * self::DAY]), self::NOW);
        $this->assertSame(Pqc::PASS, $s['rows']['validity']['state']);
        $this->assertSame(20, $s['rows']['validity']['points']);
        $this->assertSame(15, $s['days']);
        $this->assertSame([], $s['warnings']);
    }

    public function test_13_days_left_is_half_points_and_a_warning(): void
    {
        $s = Pqc::score($this->obs(['to' => self::NOW + 13 * self::DAY]), self::NOW);
        $this->assertSame(Pqc::PARTIAL, $s['rows']['validity']['state']);
        $this->assertSame(10, $s['rows']['validity']['points']);
        $this->assertSame(13, $s['days']);
        $this->assertSame([Pqc::W_SOON => (string) (self::NOW + 13 * self::DAY)], $this->codes($s));
    }

    public function test_unknown_or_unchecked_expiry_is_zero_never_a_pass(): void
    {
        $this->assertSame(0, Pqc::score($this->obs(['to' => 0]), self::NOW)['rows']['validity']['points']);
        $this->assertSame(0, Pqc::score($this->obs(['from' => self::NOW + self::DAY, 'to' => self::NOW + 200 * self::DAY]), self::NOW)['rows']['validity']['points']);
        $unverified = Pqc::score($this->obs(['to' => self::NOW + 200 * self::DAY], ['verified' => false]), self::NOW);
        $this->assertSame(0, $unverified['rows']['validity']['points']);
        $this->assertSame(50, $unverified['score']);
    }

    public function test_nothing_observed_is_left_out_of_the_total(): void
    {
        $s = Pqc::score(['handshake' => false, 'verified' => false, 'tls' => '', 'chain' => []], self::NOW);
        $this->assertSame(0, $s['score']);
        $this->assertSame(0, $s['observable']);
        foreach ($s['rows'] as $r) {
            $this->assertSame(Pqc::UNKNOWN, $r['state']);
        }
        $this->assertSame([], $s['warnings']);
        $this->assertNull($s['days']);

        // A handshake without a certificate: only TLS is observable.
        $s = Pqc::score(['handshake' => true, 'verified' => true, 'tls' => '1.3', 'chain' => []], self::NOW);
        $this->assertSame(25, $s['score']);
        $this->assertSame(25, $s['observable']);
        $this->assertSame(Pqc::UNKNOWN, $s['rows']['key']['state']);
        $this->assertSame(Pqc::UNKNOWN, $s['rows']['validity']['state']);
    }

    public function test_ml_kem_and_ml_dsa_never_count(): void
    {
        $s = Pqc::score($this->obs(), self::NOW);
        $this->assertSame(0, $s['rows']['mlkem']['points']);
        $this->assertSame(0, $s['rows']['mldsa']['points']);
        $this->assertLessThanOrEqual(70, $s['observable']);
    }

    public function test_certificate_reduced_from_openssl(): void
    {
        $c = Pqc::cert([
            'subject' => ['CN' => 'opnv.systems'],
            'issuer' => ['C' => 'US', 'O' => 'Let\'s Encrypt', 'CN' => 'E7'],
            'signatureTypeSN' => 'ecdsa-with-SHA384',
            'validFrom_time_t' => 100, 'validTo_time_t' => 200,
        ], ['type' => 3, 'bits' => 256, 'ec' => ['curve_name' => 'prime256v1']]);
        $this->assertSame(['subject' => 'opnv.systems', 'issuer' => 'Let\'s Encrypt E7', 'sig' => 'ecdsa-with-SHA384', 'key' => 'ec', 'bits' => 256, 'curve' => 'prime256v1', 'from' => 100, 'to' => 200], $c);
        $this->assertSame('rsa', Pqc::cert([], ['type' => 0, 'bits' => 2048])['key']);
        $this->assertSame('', Pqc::cert([], [])['key']);
        $this->assertSame(0, Pqc::cert([], [])['to']);
    }

    public function test_where_it_was_measured(): void
    {
        $this->assertSame('Cloudflare', Pqc::where('', Pqc::headers("HTTP/1.1 200 OK\r\nServer: cloudflare\r\nCF-RAY: 8f00-MAD\r\n\r\n")));
        $this->assertSame('Cloudflare', Pqc::where('Cloudflare, Inc. Cloudflare Inc ECC CA-3', []));
        $this->assertSame('', Pqc::where('Let\'s Encrypt E7', Pqc::headers("HTTP/1.1 200 OK\r\nServer: LiteSpeed\r\n\r\n")));
        $this->assertSame('Hostinger CDN', Pqc::where('', ['server' => 'hcdn']));
        $this->assertSame(['server' => 'LiteSpeed', 'x-a' => 'b'], Pqc::headers("HTTP/1.1 200 OK\r\nServer: LiteSpeed\r\nX-A: b\r\nX-A: c\r\n\r\nbody: no"));
    }

    public function test_a_warning_is_mailed_once_per_change(): void
    {
        $keys = array_map([Pqc::class, 'warningKey'], [['code' => Pqc::W_RSA, 'value' => '2048'], ['code' => Pqc::W_SOON, 'value' => '123']]);
        $this->assertSame(['rsa:2048', 'soon'], $keys);
        $this->assertSame(['rsa:2048', 'soon'], Pqc::fresh($keys, []));
        $this->assertSame([], Pqc::fresh($keys, $keys));
        $this->assertSame(['tls:1.2'], Pqc::fresh(['rsa:2048', 'tls:1.2'], $keys));
        // Gone and back: mailed again.
        $this->assertSame([], Pqc::fresh([], $keys));
        $this->assertSame(['soon'], Pqc::fresh(['soon'], []));
    }

    public function test_history_one_point_a_day(): void
    {
        $h = Pqc::push([], '2026-12-12', 55, 70);
        $h = Pqc::push($h, '2026-12-13', 58, 70);
        $h = Pqc::push($h, '2026-12-13', 60, 70);
        $this->assertSame([
            ['date' => '2026-12-12', 'score' => 55, 'observable' => 70],
            ['date' => '2026-12-13', 'score' => 60, 'observable' => 70],
        ], $h);
    }

    public function test_history_keeps_730_points_first_in_first_out(): void
    {
        $h = [];
        $day = strtotime('2025-01-01 00:00 UTC');
        for ($i = 0; $i < 735; $i++) {
            $h = Pqc::push($h, gmdate('Y-m-d', $day + $i * self::DAY), $i % 71, 70);
        }
        $this->assertCount(Pqc::HISTORY_MAX, $h);
        $this->assertSame(730, Pqc::HISTORY_MAX);
        $this->assertSame(gmdate('Y-m-d', $day + 5 * self::DAY), $h[0]['date']);
        $this->assertSame(gmdate('Y-m-d', $day + 734 * self::DAY), $h[729]['date']);
        // Damaged entries are dropped, not kept.
        $this->assertCount(1, Pqc::push([['date' => 'x'], 'junk'], '2026-12-13', 1, 25));
    }
}
