<?php
declare(strict_types=1);

namespace Tests\Integration;

use DracoInsomnis\Guardia\Diff;
use DracoInsomnis\Guardia\PluginCheck;
use DracoInsomnis\Guardia\PluginReplace;
use DracoInsomnis\Guardia\Quarantine;
use DracoInsomnis\Guardia\Remediation;
use DracoInsomnis\Guardia\Scanner;
use DracoInsomnis\Guardia\Store;

/**
 * Guardia P3 (docs/adr/0004): what is cleaned after an intrusion, on a real WordPress. wordpress.org is
 * answered by the test (pre_http_request), so nothing here depends on the network.
 */
final class GuardiaCleanupTest extends TestCase
{
    private const SLUG = 'draco-fake';
    private const SOURCE = 'https://plugins.svn.wordpress.org/draco-fake/tags/1.0/';
    private const MAIN = "<?php\n/*\nPlugin Name: Draco fake\nVersion: 1.0\n*/\n";
    private const LIB = "<?php\nfunction draco_fake_lib() { return 1; }\n";

    /** What wordpress.org answers for the official copy of lib.php. */
    private string $official = self::LIB;
    /** @var list<string> addresses asked for */
    private array $asked = [];

    protected function setUp(): void
    {
        parent::setUp();
        Store::ensure();
        Store::reset();
        PluginCheck::flush();
        $this->dropPlugin();
        $up = wp_upload_dir(null, false);
        foreach ((array) glob(trailingslashit((string) $up['basedir']) . 'draco-insomnis/plugin-*.json') as $f) {
            wp_delete_file((string) $f);
        }
        $dir = WP_PLUGIN_DIR . '/' . self::SLUG;
        wp_mkdir_p($dir);
        file_put_contents($dir . '/' . self::SLUG . '.php', self::MAIN);
        file_put_contents($dir . '/lib.php', self::LIB);
        file_put_contents($dir . '/readme.txt', "=== Draco fake ===\n");
        wp_clean_plugins_cache(false);
        $this->official = self::LIB;
        $this->asked = [];
        add_filter('pre_http_request', [$this, 'wordpressOrg'], 10, 3);
    }

    protected function tearDown(): void
    {
        $this->dropPlugin();
        parent::tearDown();
    }

    /**
     * @param false|array<string, mixed>|\WP_Error $pre
     * @return false|array<string, mixed>
     */
    public function wordpressOrg($pre, array $args, string $url)
    {
        if ($pre !== false) {
            return $pre;
        }
        $this->asked[] = $url;
        $answer = static fn (int $code, string $body): array => ['headers' => [], 'body' => $body, 'response' => ['code' => $code, 'message' => ''], 'cookies' => [], 'filename' => null];
        if (str_starts_with($url, 'https://api.wordpress.org/core/checksums/')) {
            return $answer(200, '{"checksums":false}');
        }
        if ($url === 'https://downloads.wordpress.org/plugin-checksums/draco-fake/1.0.json') {
            return $answer(200, (string) wp_json_encode([
                'plugin' => self::SLUG, 'version' => '1.0', 'source' => self::SOURCE,
                'files' => [
                    self::SLUG . '.php' => ['md5' => md5(self::MAIN), 'sha256' => hash('sha256', self::MAIN)],
                    'lib.php' => ['md5' => md5(self::LIB), 'sha256' => hash('sha256', self::LIB)],
                    'readme.txt' => ['md5' => 'x', 'sha256' => hash('sha256', 'another readme')],
                ],
            ]));
        }
        if (str_starts_with($url, 'https://downloads.wordpress.org/plugin-checksums/')) {
            return $answer(404, '{"error":"Not found"}');
        }
        if ($url === self::SOURCE . 'lib.php') {
            return $answer(200, $this->official);
        }

        return $pre;
    }

    private function dropPlugin(): void
    {
        $dir = WP_PLUGIN_DIR . '/' . self::SLUG;
        foreach ((array) glob($dir . '/*') as $f) {
            @unlink((string) $f);
        }
        @rmdir($dir);
        wp_clean_plugins_cache(false);
    }

    private function itemId(string $key): int
    {
        return Store::idOf(Diff::PLUGIN_FILE . '|' . self::SLUG . '/' . $key);
    }

    private function admin(): int
    {
        $u = $this->user('administrator');
        wp_set_current_user($u->ID);

        return (int) $u->ID;
    }

    public function test_a_modified_and_an_extra_plugin_file_are_found_and_unknown_plugins_are_not_checked(): void
    {
        $base = Scanner::run();
        $this->assertNotNull($base);
        $this->assertSame(0, $this->itemId('lib.php'), 'the untouched plugin gives nothing');
        $this->assertContains('https://downloads.wordpress.org/plugin-checksums/draco-fake/1.0.json', $this->asked);
        $this->assertArrayNotHasKey(Diff::PLUGIN_FILE, (array) $base['partial']);

        $dir = WP_PLUGIN_DIR . '/' . self::SLUG;
        file_put_contents($dir . '/lib.php', self::LIB . "if (isset(\$_POST['x'])) { eval(\$_POST['x']); }\n");
        file_put_contents($dir . '/wp-cache.php', "<?php @eval(base64_decode(\$_REQUEST['c']));\n");
        file_put_contents($dir . '/readme.txt', "changed readme\n");
        $last = Scanner::run();
        $this->assertNotNull($last);
        $this->assertSame(2, (int) ($last['events'][Diff::NEW] ?? 0), 'the modified file and the extra one; not the readme');
        $mod = Store::item($this->itemId('lib.php'));
        $extra = Store::item($this->itemId('wp-cache.php'));
        $this->assertNotNull($mod);
        $this->assertNotNull($extra);
        $this->assertStringStartsWith('modified:', (string) $mod['fingerprint']);
        $this->assertSame('extra', (string) $extra['fingerprint']);
        $this->assertSame([Remediation::REPLACE_PLUGIN], Remediation::allowed(Diff::PLUGIN_FILE, (string) $mod['fingerprint'], (string) $mod['state'], (string) $mod['remediation']));
        $this->assertSame([Remediation::BLOCK, Remediation::QUARANTINE], Remediation::allowed(Diff::PLUGIN_FILE, 'extra', (string) $extra['state'], (string) $extra['remediation']));
        $high = array_values(array_filter(Store::findings(), static fn (array $f): bool => (string) $f['kind'] === Diff::PLUGIN_FILE));
        $this->assertSame([Diff::HIGH, Diff::HIGH], array_column($high, 'severity'), 'a modified file, and an extra one with dangerous calls');
        $this->assertNotContains(self::SLUG, (array) $last['unchecked']);
        $others = array_diff(array_column(PluginCheck::plugins(), 'slug'), [self::SLUG]);
        if ($others !== []) {
            $this->assertSame(array_values($others), array_values((array) $last['unchecked']), 'plugins wordpress.org does not know are listed, not reported');
        }
    }

    public function test_a_modified_file_is_replaced_with_the_official_copy_and_can_be_put_back(): void
    {
        Scanner::run();
        $file = WP_PLUGIN_DIR . '/' . self::SLUG . '/lib.php';
        $bad = self::LIB . "eval(\$_POST['x']);\n";
        file_put_contents($file, $bad);
        Scanner::run();
        $id = $this->itemId('lib.php');
        $uid = $this->admin();

        $this->official = "<?php // not what wordpress.org has\n";
        $this->assertSame(PluginReplace::NOT_OFFICIAL, PluginReplace::run($id, $uid));
        $this->assertSame($bad, file_get_contents($file), 'a copy that does not match the checksum is not used');

        $this->official = self::LIB;
        $this->assertSame(Quarantine::OK, PluginReplace::run($id, $uid));
        $this->assertSame(self::LIB, file_get_contents($file));
        $item = (array) Store::item($id);
        $this->assertSame(Remediation::QUARANTINED, $item['remediation']);
        $this->assertSame(Diff::MISSING, $item['state']);
        $entries = array_values(array_filter(Quarantine::entries(), static fn (array $e): bool => (string) $e['kind'] === Diff::PLUGIN_FILE));
        $this->assertCount(1, $entries);
        $this->assertSame(hash('sha256', $bad), $entries[0]['sha256']);
        $this->assertSame(Quarantine::NOT_ALLOWED, PluginReplace::run($id, $uid), 'not twice');

        $this->assertSame(Quarantine::OK, Quarantine::restore((string) $entries[0]['name'], $uid), 'over the official copy');
        $this->assertSame($bad, file_get_contents($file));
        $this->assertSame(Remediation::NONE, (string) Store::item($id)['remediation']);

        $last = Scanner::run();
        $this->assertSame(0, (int) ($last['events'][Diff::BACK] ?? 0), 'putting it back is not a reappearance');
    }

    public function test_an_extra_file_goes_to_quarantine(): void
    {
        Scanner::run();
        $file = WP_PLUGIN_DIR . '/' . self::SLUG . '/wp-cache.php';
        file_put_contents($file, "<?php system(\$_GET['c']);\n");
        Scanner::run();
        $uid = $this->admin();
        $this->assertSame(Quarantine::OK, Quarantine::put($this->itemId('wp-cache.php'), $uid));
        $this->assertFileDoesNotExist($file);
        $last = Scanner::run();
        $this->assertSame(0, (int) ($last['events'][Diff::GONE] ?? 0), 'taken away by an administrator, not «gone»');
        file_put_contents($file, "<?php system(\$_GET['c']);\n");
        $last = Scanner::run();
        $this->assertSame(1, (int) ($last['events'][Diff::BACK] ?? 0), 'put there again: a reappearance');
    }

    public function test_an_unreachable_wordpress_org_does_not_make_findings_disappear(): void
    {
        Scanner::run();
        file_put_contents(WP_PLUGIN_DIR . '/' . self::SLUG . '/x.php', "<?php echo 1;\n");
        Scanner::run();
        $this->assertGreaterThan(0, $this->itemId('x.php'));
        $up = wp_upload_dir(null, false);
        foreach ((array) glob(trailingslashit((string) $up['basedir']) . 'draco-insomnis/plugin-*.json') as $f) {
            wp_delete_file((string) $f);
        }
        PluginCheck::flush();
        add_filter('pre_http_request', static fn ($pre, $args, $url) => str_contains((string) $url, 'plugin-checksums') ? new \WP_Error('http_request_failed', 'timed out') : $pre, 5, 3);
        $last = Scanner::run();
        $this->assertSame('timed out', $last['partial'][Diff::PLUGIN_FILE] ?? '');
        $this->assertSame(0, (int) ($last['events'][Diff::GONE] ?? 0));
        $this->assertSame(Diff::PRESENT, (string) Store::item($this->itemId('x.php'))['state']);
    }
}
