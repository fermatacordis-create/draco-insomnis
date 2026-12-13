<?php
declare(strict_types=1);

namespace Tests\Integration;

use DracoInsomnis\Guardia\Diff;
use DracoInsomnis\Guardia\Scanner;
use DracoInsomnis\Guardia\Store;
use DracoInsomnis\Guardia\UploadsWatch;

/**
 * Uploads, phase 2 (13-dic-2026): a new PHP file in the media folder starts the scan within the hour; one
 * that cannot do anything is only a note. On a real WordPress, without the network.
 */
final class GuardiaUploadsWatchTest extends TestCase
{
    private string $dir = '';

    protected function setUp(): void
    {
        parent::setUp();
        Store::ensure();
        Store::reset();
        delete_option(UploadsWatch::OPTION);
        update_option(Scanner::OPTION_AUTO, 'yes');
        add_filter('pre_http_request', [$this, 'offline'], 10, 3);
        $up = wp_upload_dir(null, false);
        $this->dir = trailingslashit((string) $up['basedir']) . 'draco-watch-test';
        wp_mkdir_p($this->dir);
    }

    protected function tearDown(): void
    {
        foreach ((array) glob($this->dir . '/*') as $f) {
            wp_delete_file((string) $f);
        }
        @rmdir($this->dir); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_rmdir -- the test's own folder
        remove_filter('pre_http_request', [$this, 'offline'], 10);
        delete_transient('draco_guardia_lock');
        parent::tearDown();
    }

    /**
     * @param mixed $pre
     * @param array<string, mixed> $args
     * @return \WP_Error
     */
    public function offline($pre, $args, string $url)
    {
        return new \WP_Error('offline', 'no network in this test');
    }

    /** @return array<string, string> item key under uploads => severity of its last finding */
    private function found(): array
    {
        $out = [];
        foreach (Store::findings(500) as $f) {
            if ($f['kind'] === Diff::UPLOAD_PHP && !isset($out[$f['item_key']])) {
                $out[(string) $f['item_key']] = (string) $f['severity'];
            }
        }

        return $out;
    }

    public function test_a_new_php_file_in_uploads_starts_the_scan(): void
    {
        $this->assertNotNull(Scanner::run(), 'the baseline');
        $this->assertSame([], $this->found());

        UploadsWatch::run();
        $this->assertSame(0, (int) get_option(UploadsWatch::OPTION)['new'], 'nothing new: no scan');

        file_put_contents($this->dir . '/x.php', "<?php echo strtoupper('hi');\n");
        file_put_contents($this->dir . '/index.php', "<?php\n// Silence is golden.\n");
        file_put_contents($this->dir . '/cat.php.jpg', "<?php echo 'not a picture';\n");
        UploadsWatch::run();

        $found = $this->found();
        $this->assertSame(Diff::MEDIUM, $found['draco-watch-test/x.php'] ?? null, 'new code in uploads');
        $this->assertSame(Diff::INFO, $found['draco-watch-test/index.php'] ?? null, 'a «Silence is golden» guard is a note');
        $this->assertSame(Diff::MEDIUM, $found['draco-watch-test/cat.php.jpg'] ?? null, 'a .php.jpg is read too');
        $this->assertSame(3, (int) get_option(UploadsWatch::OPTION)['new']);

        UploadsWatch::run();
        $this->assertSame(0, (int) get_option(UploadsWatch::OPTION)['new'], 'seen by the scan: nothing new');
    }

    public function test_nothing_happens_before_the_baseline_or_with_the_scans_off(): void
    {
        file_put_contents($this->dir . '/y.php', "<?php echo 1;\n");
        UploadsWatch::run();
        $this->assertNull(Scanner::last());
        $this->assertFalse(get_option(UploadsWatch::OPTION));

        $this->assertNotNull(Scanner::run());
        update_option(Scanner::OPTION_AUTO, 'no');
        wp_delete_file($this->dir . '/y.php');
        file_put_contents($this->dir . '/z.php', "<?php echo 2;\n");
        UploadsWatch::run();
        $this->assertArrayNotHasKey('draco-watch-test/z.php', $this->found());
    }
}
