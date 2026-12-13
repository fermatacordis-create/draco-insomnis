<?php
declare(strict_types=1);

namespace Tests\Integration;

use DracoInsomnis\Guardia\Alerts;
use DracoInsomnis\Guardia\Pqc;
use DracoInsomnis\Guardia\PqcCard;
use DracoInsomnis\Guardia\PqcCheck;

/**
 * Quantum readiness (docs/adr/0015), phases 1 and 2, on a real WordPress: what is kept, the history, the
 * e-mail once per change and the card. The connection is replaced by the filter, so no network is used.
 */
final class GuardiaPqcTest extends TestCase
{
    /** @var array<string, mixed>|null what the «connection» shows in this test */
    private ?array $seen = null;

    protected function setUp(): void
    {
        parent::setUp();
        add_filter('draco_insomnis_pqc_pre_observe', [$this, 'observed'], 10, 2);
    }

    protected function tearDown(): void
    {
        wp_clear_scheduled_hook(PqcCheck::HOOK);
        parent::tearDown();
    }

    /** @return array<string, mixed>|null */
    public function observed($pre, string $host)
    {
        return $this->seen;
    }

    /** @param array<string, mixed> $leaf */
    private function site(string $tls, array $leaf): void
    {
        $this->seen = [
            'handshake' => true, 'verified' => true, 'tls' => $tls, 'cipher' => 'TLS_AES_256_GCM_SHA384', 'where' => '',
            'chain' => [$leaf + ['subject' => 'example.org', 'issuer' => 'Let\'s Encrypt E7', 'sig' => 'ecdsa-with-SHA384', 'key' => 'ec', 'bits' => 256, 'curve' => 'prime256v1', 'from' => time() - DAY_IN_SECONDS, 'to' => time() + 200 * DAY_IN_SECONDS]],
        ];
    }

    /** @return list<array{to: mixed, subject: string, message: string, headers: mixed}> */
    private function readinessMails(): array
    {
        return array_values(array_filter($this->mails, static fn (array $m): bool => str_contains($m['subject'], 'Quantum readiness')));
    }

    public function test_a_good_site_is_kept_with_its_point_and_no_mail(): void
    {
        $this->site('1.3', []);
        PqcCheck::run();
        $last = PqcCheck::last();
        $this->assertNotNull($last);
        $this->assertTrue($last['handshake']);
        $this->assertSame('1.3', $last['tls']);
        $this->assertSame([['date' => gmdate('Y-m-d'), 'score' => 70, 'observable' => 70]], PqcCheck::history());
        $this->assertSame([], $this->readinessMails());
        $this->assertSame([], get_option(PqcCheck::OPTION_ALERTED));
    }

    public function test_warnings_are_mailed_once_per_change(): void
    {
        $this->site('1.2', ['key' => 'rsa', 'bits' => 2048, 'curve' => '', 'sig' => 'sha256WithRSAEncryption', 'to' => time() + 10 * DAY_IN_SECONDS]);
        PqcCheck::run();
        $mails = $this->readinessMails();
        $this->assertCount(1, $mails);
        $this->assertStringContainsString('RSA 2048', $mails[0]['message']);
        $this->assertStringContainsString('TLS 1.2', $mails[0]['message']);
        $this->assertStringContainsString('under 14 days', $mails[0]['message']);
        $this->assertSame([['date' => gmdate('Y-m-d'), 'score' => 10, 'observable' => 70]], PqcCheck::history());

        PqcCheck::run(); // the same: no second e-mail, and still one point today
        $this->assertCount(1, $this->readinessMails());
        $this->assertCount(1, PqcCheck::history());

        $this->site('1.3', []); // fixed
        PqcCheck::run();
        $this->assertCount(1, $this->readinessMails());
        $this->assertSame([], get_option(PqcCheck::OPTION_ALERTED));

        $this->site('1.2', []); // back: a new change
        PqcCheck::run();
        $this->assertCount(2, $this->readinessMails());
    }

    public function test_a_lets_encrypt_certificate_15_days_from_expiry_is_full_points_and_13_days_warns(): void
    {
        $this->site('1.3', ['to' => time() + 15 * DAY_IN_SECONDS]);
        PqcCheck::run();
        $this->assertSame(70, PqcCheck::history()[0]['score']);
        $this->assertSame([], $this->readinessMails());
        $this->site('1.3', ['to' => time() + 13 * DAY_IN_SECONDS]);
        PqcCheck::run();
        $this->assertSame(60, PqcCheck::history()[0]['score']);
        $this->assertCount(1, $this->readinessMails());
        $this->assertSame(['soon'], get_option(PqcCheck::OPTION_ALERTED));
    }

    public function test_the_email_switch_is_respected(): void
    {
        update_option(Alerts::OPTION, 'no');
        $this->site('1.2', []);
        PqcCheck::run();
        $this->assertSame([], $this->readinessMails());
        $this->assertCount(1, PqcCheck::history(), 'the card and the history do not depend on the e-mail');
    }

    public function test_a_day_without_a_connection_keeps_no_point_and_mails_nothing_again(): void
    {
        $this->site('1.2', []);
        PqcCheck::run();
        $this->assertCount(1, $this->readinessMails());
        $this->seen = ['handshake' => false, 'error' => PqcCheck::ERR_CONNECT];
        PqcCheck::run();
        $this->assertSame(['tls:1.2'], get_option(PqcCheck::OPTION_ALERTED), 'nothing observed is not a fix');
        $this->assertSame(0, Pqc::score((array) PqcCheck::last(), time())['observable']);
        $this->assertCount(1, PqcCheck::history());
        $this->site('1.2', []);
        PqcCheck::run();
        $this->assertCount(1, $this->readinessMails());
    }

    public function test_without_https_nothing_is_observed(): void
    {
        remove_filter('draco_insomnis_pqc_pre_observe', [$this, 'observed'], 10);
        $home = static fn (): string => 'http://example.org';
        add_filter('home_url', $home);
        $obs = PqcCheck::observe();
        remove_filter('home_url', $home);
        $this->assertSame(PqcCheck::ERR_NOT_HTTPS, $obs['error']);
        $this->assertFalse($obs['handshake']);
        $this->assertSame([], $obs['chain']);
    }

    public function test_the_card_shows_unknown_rows_as_not_counted(): void
    {
        $this->site('1.3', ['to' => time() + 10 * DAY_IN_SECONDS]);
        PqcCheck::run();
        if (!function_exists('submit_button')) {
            require_once ABSPATH . 'wp-admin/includes/template.php';
        }
        ob_start();
        PqcCard::render(static fn (string $do): string => '<form data-do="' . esc_attr($do) . '">');
        $html = (string) ob_get_clean();
        $this->assertStringContainsString('Quantum readiness', $html);
        $this->assertStringContainsString('60 / 70 observable', $html);
        $this->assertStringContainsString('Unknown (not visible from PHP)', $html);
        $this->assertStringContainsString('not counted', $html);
        $this->assertStringContainsString('ECDSA P-256', $html);
        $this->assertStringContainsString('in under 14 days', $html);
        $this->assertStringContainsString('data-do="pqc_now"', $html);
        $this->assertStringNotContainsString('quantum encryption', strtolower($html));
    }

    public function test_it_does_not_change_the_security_posture(): void
    {
        $before = \DracoInsomnis\Guardia\PostureFacts::score();
        $this->site('1.0', ['key' => 'rsa', 'bits' => 1024, 'curve' => '', 'to' => time() - DAY_IN_SECONDS]);
        PqcCheck::run();
        $this->assertSame($before['score'], \DracoInsomnis\Guardia\PostureFacts::score()['score']);
    }

    public function test_it_is_scheduled_once_a_day(): void
    {
        wp_clear_scheduled_hook(PqcCheck::HOOK);
        PqcCheck::schedule();
        $this->assertNotFalse(wp_next_scheduled(PqcCheck::HOOK));
        $this->assertSame('daily', wp_get_schedule(PqcCheck::HOOK));
    }
}
