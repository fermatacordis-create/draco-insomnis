<?php
declare(strict_types=1);

namespace Tests\Integration;

use DracoInsomnis\Guardia\PluginCheck;
use DracoInsomnis\Guardia\ThemeCheck;

/**
 * A host's must-use plugin between WordPress and wordpress.org, which makes an error of every answer that
 * is not a package (Hostinger's «Smart Auto Updates» 1.0.10): «not on wordpress.org» is still understood.
 */
final class GuardiaHostProxyTest extends TestCase
{
    private const SLUG = 'draco-fake-proxied';

    /** What wordpress.org answers, or null when it cannot be reached. @var array{0: int, 1: string}|null */
    private ?array $wporg = [404, ''];
    /** What the host's copy answers. @var array{0: int, 1: string} */
    private array $copy = [404, ''];
    private int $asked = 0;

    protected function setUp(): void
    {
        parent::setUp();
        $this->clean();
        add_filter('pre_http_request', [$this, 'proxy'], 10, 3);
    }

    protected function tearDown(): void
    {
        remove_filter('pre_http_request', [$this, 'proxy'], 10);
        $this->clean();
        parent::tearDown();
    }

    public function test_a_plugin_that_is_not_on_wordpress_org_is_unknown_and_kept(): void
    {
        $this->assertSame(PluginCheck::UNKNOWN, PluginCheck::sums(self::SLUG, '1.0'));
        $asked = $this->asked;
        PluginCheck::flush();
        $this->assertSame(PluginCheck::UNKNOWN, PluginCheck::sums(self::SLUG, '1.0'));
        $this->assertSame($asked, $this->asked, 'kept for a week: not asked again at every scan');
    }

    public function test_a_theme_that_is_not_on_wordpress_org_is_unknown_so_its_own_files_are_watched(): void
    {
        $this->assertSame(ThemeCheck::UNKNOWN, ThemeCheck::sums(self::SLUG, '1.0'));
    }

    public function test_the_checksums_of_a_small_plugin_are_read(): void
    {
        $this->wporg = $this->copy = [200, (string) wp_json_encode([
            'plugin' => self::SLUG,
            'version' => '1.0',
            'source' => 'https://plugins.svn.wordpress.org/' . self::SLUG . '/tags/1.0/',
            'files' => ['a.php' => ['md5' => md5('a'), 'sha256' => hash('sha256', 'a')]],
        ])];
        $sums = PluginCheck::sums(self::SLUG, '1.0');
        $this->assertIsArray($sums);
        $this->assertSame([hash('sha256', 'a')], $sums['files']['a.php']);
    }

    public function test_what_only_the_copy_says_is_not_wordpress_org_and_is_asked_again(): void
    {
        $this->wporg = null;
        $this->assertStringContainsString('could not resolve', (string) PluginCheck::sums(self::SLUG, '1.0'));
        $this->assertStringContainsString('could not resolve', (string) ThemeCheck::sums(self::SLUG, '1.0'));
        $this->wporg = [503, ''];
        $this->assertStringContainsString('503', (string) PluginCheck::sums(self::SLUG, '1.0'));
        $this->assertStringContainsString('503', (string) ThemeCheck::sums(self::SLUG, '1.0'));
    }

    public function test_nothing_keeps_listening(): void
    {
        PluginCheck::sums(self::SLUG, '1.0');
        ThemeCheck::sums(self::SLUG, '1.0');
        $this->assertFalse(has_filter('http_response'));
    }

    /** As the host's plugin does: its copy first, then wordpress.org; anything but a big 200 is an error. */
    public function proxy($pre, array $args, string $url)
    {
        if (!str_starts_with($url, 'https://downloads.wordpress.org/')) {
            return $pre;
        }
        $this->asked++;
        $this->answer($this->copy, $args, str_replace('downloads.wordpress.org', 'copy.example', $url));
        if ($this->wporg === null) {
            return new \WP_Error('http_request_failed', 'could not resolve');
        }
        $this->answer($this->wporg, $args, $url);

        return new \WP_Error('host_package_download_failed', sprintf('Package download failed: not a package (HTTP %d).', $this->wporg[0]));
    }

    /** One real answer, which WordPress passes through «http_response». @param array{0: int, 1: string} $answer */
    private function answer(array $answer, array $args, string $url): void
    {
        apply_filters('http_response', ['headers' => [], 'body' => $answer[1], 'response' => ['code' => $answer[0], 'message' => ''], 'cookies' => [], 'filename' => null], $args, $url);
    }

    private function clean(): void
    {
        PluginCheck::flush();
        ThemeCheck::flush();
        $up = wp_upload_dir(null, false);
        foreach ((array) glob(trailingslashit((string) $up['basedir']) . 'draco-insomnis/*-' . self::SLUG . '@*.json') as $f) {
            wp_delete_file((string) $f);
        }
    }
}
