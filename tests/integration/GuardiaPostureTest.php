<?php
declare(strict_types=1);

namespace Tests\Integration;

use DracoInsomnis\Guardia\Diff;
use DracoInsomnis\Guardia\Posture;
use DracoInsomnis\Guardia\PostureFacts;
use DracoInsomnis\Guardia\Remediation;
use DracoInsomnis\Guardia\Scanner;
use DracoInsomnis\Guardia\Store;

/** The security posture score from a real WordPress (docs/adr/0006). */
final class GuardiaPostureTest extends TestCase
{
    private string $file = '';

    protected function setUp(): void
    {
        parent::setUp();
        Store::ensure();
        Store::reset();
        $up = wp_upload_dir(null, false);
        $this->file = (string) $up['basedir'] . '/draco-sps-test.php';
        // wordpress.org is not asked in this test: core and plugin checksums answer «no data».
        add_filter('pre_http_request', static function ($pre, $args, $url) {
            if (str_contains((string) $url, 'api.wordpress.org/core/checksums')) {
                return ['headers' => [], 'body' => '{"checksums":false}', 'response' => ['code' => 200, 'message' => ''], 'cookies' => [], 'filename' => null];
            }
            if (str_contains((string) $url, 'plugin-checksums')) {
                return ['headers' => [], 'body' => '{}', 'response' => ['code' => 404, 'message' => ''], 'cookies' => [], 'filename' => null];
            }

            return $pre;
        }, 10, 3);
    }

    protected function tearDown(): void
    {
        @unlink($this->file);
        parent::tearDown();
    }

    /** @return array<string, int> cause => points */
    private static function causes(): array
    {
        return array_column(PostureFacts::score()['causes'], 'points', 'key');
    }

    public function test_before_any_scan_guardia_is_not_checked(): void
    {
        $s = PostureFacts::score();
        $this->assertContains(Posture::UNCHECKED_GUARDIA, $s['unchecked']);
        $this->assertContains(Posture::UNCHECKED_EXPOSURE, $s['unchecked']);
    }

    public function test_an_open_finding_counts_until_it_is_expected_and_counts_again_when_it_changes(): void
    {
        Scanner::run();
        update_option(Store::OPTION_REVIEWED, gmdate('Y-m-d H:i'));
        file_put_contents($this->file, "<?php echo 'hello';\n");
        Scanner::run();
        $this->assertSame(2, self::causes()[Posture::MEDIUM] ?? 0, 'a new PHP file in uploads without dangerous calls is medium: −2');

        $id = Store::idOf(Diff::UPLOAD_PHP . '|draco-sps-test.php');
        $this->assertSame([Remediation::ACCEPT], Remediation::acceptance(Diff::UPLOAD_PHP, (string) Store::item($id)['fingerprint'], Diff::PRESENT, Remediation::NONE));
        $u = $this->user('administrator');
        $this->assertTrue(Store::remediate($id, Remediation::ACCEPT, $u->ID));
        $this->assertArrayNotHasKey(Posture::MEDIUM, self::causes(), 'expected: no longer counted');
        Scanner::run();
        $this->assertSame(Remediation::ACCEPTED, (string) Store::item($id)['remediation'], 'a scan that sees it unchanged keeps it expected');

        file_put_contents($this->file, "<?php eval(\$_POST['x']);\n");
        Scanner::run();
        $this->assertSame(Remediation::NONE, (string) Store::item($id)['remediation'], 'it changed: a finding again');
        $this->assertSame(5, self::causes()[Posture::HIGH] ?? 0, 'now with dangerous calls: high');

        $this->assertTrue(Store::remediate($id, Remediation::ACCEPT, $u->ID));
        $this->assertTrue(Store::remediate($id, Remediation::UNACCEPT, $u->ID));
        $this->assertSame(5, self::causes()[Posture::HIGH] ?? 0, '«no longer expected» counts it again');
        $this->assertGreaterThanOrEqual(4, count(PostureFacts::history()), 'one score kept per scan');
    }

    public function test_settings_count(): void
    {
        update_option('draco_mfa_enabled', 'no');
        $this->assertSame(15, self::causes()[Posture::MFA_OFF] ?? 0);
        // home_url() may already be http in the test site: force each case, and always put it back (the
        // CI's HTTP tests run on this same database afterwards).
        $home = (string) get_option('home');
        try {
            update_option('home', preg_replace('#^https?://#', 'http://', $home));
            $this->assertSame(10, self::causes()[Posture::NO_HTTPS] ?? 0);
            update_option('home', preg_replace('#^https?://#', 'https://', $home));
            $this->assertArrayNotHasKey(Posture::NO_HTTPS, self::causes());
        } finally {
            update_option('home', $home);
        }
        set_site_transient('update_core', (object) ['updates' => [(object) ['response' => 'upgrade', 'current' => '99.0']], 'last_checked' => time()]);
        $this->assertSame(15, self::causes()[Posture::CORE_UPDATE] ?? 0);
        delete_site_transient('update_core');
        $this->assertContains(Posture::UNCHECKED_CORE, PostureFacts::score()['unchecked']);
    }
}
