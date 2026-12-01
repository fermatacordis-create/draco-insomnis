<?php
declare(strict_types=1);

namespace Tests\Integration;

use DracoInsomnis\Firewall\PluginShield as S;

/**
 * The plugin shield (docs/adr/0010): which plugins and how, whose callback it is, a visitor's AJAX action
 * recorded, a REST route refused, and the folder rules. Blocking an AJAX action ends the request with the
 * firewall's page, so that part is checked over HTTP (tests/ci and wporg-draco/clean/vpatch.sh).
 */
final class PluginShieldTest extends TestCase
{
    private const SLUG = 'draco-vuln-demo';

    /** A plugin of our own, as WordPress would load it: an AJAX action, an admin-post action and a REST handler. */
    private function demo(): void
    {
        $dir = WP_PLUGIN_DIR . '/' . self::SLUG;
        if (!is_dir($dir)) {
            mkdir($dir, 0755, true);
        }
        $file = $dir . '/demo.php';
        file_put_contents($file, "<?php\n/* Plugin Name: Draco vuln demo\nVersion: 1.0.0 */\n"
            . "if (!function_exists('draco_vuln_demo_ajax')) { function draco_vuln_demo_ajax() { echo 'ran'; } }\n"
            . "class Draco_Vuln_Demo { public static function rest() { return ['ran' => true]; } public function post() {} }\n");
        require_once $file;
        add_action('wp_ajax_nopriv_demo_action', 'draco_vuln_demo_ajax');
        add_action('admin_post_nopriv_demo_post', [new \Draco_Vuln_Demo(), 'post']);
        // Its REST route's handler is passed straight to atRest() below.
    }

    private function finding(string $severity = 'critical', bool $unauth = true, string $version = '1.0.0'): array
    {
        return ['type' => 'plugin', 'slug' => self::SLUG, 'name' => 'Draco vuln demo', 'version' => $version, 'active' => true, 'uuid' => 'u1',
            'title' => 'Unauthenticated SQL injection', 'severity' => $severity, 'score' => 9.8, 'unauth' => $unauth, 'cve' => ['CVE-2026-0001'], 'fixed' => '1.0.1', 'link' => ''];
    }

    /** As if «Known vulnerabilities» had run and found the demo plugin. */
    private function shield(string $severity = 'critical'): void
    {
        update_option('draco_advisories_enabled', 'yes');
        $plugins = [self::SLUG => ['version' => '1.0.0', 'active' => true]];
        $list = S::choose([$this->finding($severity)], $plugins, []);
        foreach ($list as &$s) {
            $s['since'] = time();
            $s['folder'] = '';
        }
        unset($s);
        update_option(S::OPTION_LIST, $list);
    }

    public function test_which_plugins_and_how(): void
    {
        $p = [self::SLUG => ['version' => '1.0.0', 'active' => true]];
        $this->assertSame('block', S::choose([$this->finding('critical')], $p, [])[self::SLUG]['mode']);
        $this->assertSame('block', S::choose([$this->finding('high')], $p, [])[self::SLUG]['mode']);
        $this->assertSame('log', S::choose([$this->finding('medium')], $p, [])[self::SLUG]['mode']);
        $this->assertSame([], S::choose([$this->finding('info')], $p, []), 'low: no shield');
        $this->assertSame([], S::choose([$this->finding('critical', false)], $p, []), 'needs a login: no shield');
        $this->assertSame([], S::choose([$this->finding()], [self::SLUG => ['version' => '1.0.0', 'active' => false]], []), 'inactive');
        $this->assertSame([], S::choose([$this->finding()], [self::SLUG => ['version' => '1.0.1', 'active' => true]], []), 'updated since the check');
        $both = S::choose([$this->finding('medium'), $this->finding('critical')], $p, []);
        $this->assertSame(['block', 'critical'], [$both[self::SLUG]['mode'], $both[self::SLUG]['severity']], 'the worst one decides');
        $own = S::choose([$this->finding('critical')], $p, [self::SLUG => ['mode' => 'log', 'version' => '1.0.0']]);
        $this->assertSame(['log', true], [$own[self::SLUG]['mode'], $own[self::SLUG]['chosen']], 'the owner\'s choice');
        $old = S::choose([$this->finding('critical')], $p, [self::SLUG => ['mode' => 'off', 'version' => '0.9']]);
        $this->assertSame('block', $old[self::SLUG]['mode'], 'a choice made on another version no longer holds');
    }

    public function test_whose_callback_it_is(): void
    {
        $this->demo();
        $this->assertSame(self::SLUG, S::ownerOf('draco_vuln_demo_ajax', WP_PLUGIN_DIR));
        $this->assertSame(self::SLUG, S::ownerOf(['Draco_Vuln_Demo', 'rest'], WP_PLUGIN_DIR));
        $this->assertSame(self::SLUG, S::ownerOf('Draco_Vuln_Demo::rest', WP_PLUGIN_DIR));
        $this->assertSame(self::SLUG, S::ownerOf([new \Draco_Vuln_Demo(), 'post'], WP_PLUGIN_DIR));
        $this->assertSame('', S::ownerOf('wp_die', WP_PLUGIN_DIR), 'WordPress itself');
        $this->assertSame('', S::ownerOf(static function (): void {}, WP_PLUGIN_DIR), 'a closure outside the plugins folder');
        $this->assertSame('', S::ownerOf('no_such_function', WP_PLUGIN_DIR));
    }

    public function test_a_visitor_ajax_action_is_recorded_in_record_mode(): void
    {
        $this->demo();
        $this->shield('medium');
        add_filter('wp_doing_ajax', '__return_true');
        $_POST['action'] = 'demo_action';
        $_SERVER['REMOTE_ADDR'] = self::VISITOR_IP;
        S::atAdminInit();
        global $wpdb;
        $row = $wpdb->get_row("SELECT endpoint, verdict, reasons FROM {$wpdb->prefix}draco_events ORDER BY id DESC LIMIT 1", ARRAY_A);
        $this->assertSame(['vpatch:' . self::SLUG, 'doubtful'], [$row['endpoint'] ?? '', $row['verdict'] ?? '']);
        $this->assertStringContainsString('vpatch_ajax', (string) $row['reasons']);
    }

    public function test_other_actions_and_logged_in_users_are_left_alone(): void
    {
        $this->demo();
        $this->shield('critical');
        add_filter('wp_doing_ajax', '__return_true');
        $_SERVER['REMOTE_ADDR'] = self::VISITOR_IP;
        $_POST['action'] = 'heartbeat';
        S::atAdminInit(); // an action of WordPress itself: it would have ended the test if refused
        $_POST['action'] = 'demo_action';
        wp_set_current_user($this->user('subscriber')->ID);
        S::atAdminInit(); // logged in: goes on
        $this->addToAssertionCount(2);
    }

    public function test_a_visitor_rest_request_is_refused_in_block_mode(): void
    {
        $this->demo();
        $this->shield('critical');
        $_SERVER['REMOTE_ADDR'] = self::VISITOR_IP;
        $handler = ['callback' => ['Draco_Vuln_Demo', 'rest']];
        $request = new \WP_REST_Request('GET', '/demo/v1/thing');
        $got = S::atRest(null, $handler, $request);
        $this->assertInstanceOf(\WP_Error::class, $got);
        $this->assertSame(403, $got->get_error_data()['status'] ?? 0);
        $this->assertNull(S::atRest(null, ['callback' => 'rest_get_server'], $request), 'another plugin\'s or WordPress\'s route');
        wp_set_current_user($this->user('subscriber')->ID);
        $this->assertNull(S::atRest(null, $handler, $request), 'logged in');
        wp_set_current_user(0);
        update_option(S::OPTION_ENABLED, 'no');
        $this->assertNull(S::atRest(null, $handler, $request), 'switched off');
    }

    public function test_rebuild_follows_the_check_and_the_owner(): void
    {
        $this->demo();
        update_option('draco_advisories_enabled', 'yes');
        update_option('draco_advisories_result', ['at' => time(), 'checked' => 1, 'pending' => 0, 'errors' => 0, 'items' => [$this->finding('critical')]]);
        // get_plugins() reads the header: the demo plugin is there, but inactive until listed. Draco itself
        // stays active (tearDown() puts the list back): later CI steps run against this same site.
        $this->active = (array) get_option('active_plugins', []);
        update_option('active_plugins', array_merge($this->active, [self::SLUG . '/demo.php']));
        wp_cache_delete('plugins', 'plugins');
        $this->mails = [];
        update_option('draco_guardia_alerts', 'yes');
        S::rebuild();
        $list = S::shielded();
        $this->assertSame('block', $list[self::SLUG]['mode'] ?? '');
        $this->assertContains($list[self::SLUG]['folder'], ['ok', 'not_effective'], 'the folder rule was tried and checked');
        if ($list[self::SLUG]['folder'] === 'not_effective') {
            $this->assertFileDoesNotExist(WP_PLUGIN_DIR . '/' . self::SLUG . '/.htaccess', 'taken away again when the server does not obey');
        }
        $this->assertNotSame([], $this->mails, 'the administrators were told');
        $this->assertTrue(S::setMode(self::SLUG, 'off'));
        $this->assertSame('off', S::shielded()[self::SLUG]['mode']);
        $this->assertSame('', S::modeOf(self::SLUG));
        $this->assertTrue(S::setMode(self::SLUG, 'auto'));
        $this->assertSame('block', S::shielded()[self::SLUG]['mode']);
        update_option('active_plugins', $this->active);
        S::rebuild();
        $this->assertSame([], S::shielded(), 'switched off: the shield goes');
        $this->assertFalse(S::setMode(self::SLUG, 'block'));
    }

    /** @var list<string>|null the active plugins before a test changed them */
    private ?array $active = null;

    protected function tearDown(): void
    {
        if ($this->active !== null) {
            update_option('active_plugins', $this->active);
        }
        foreach (['.htaccess', 'demo.php'] as $f) {
            @unlink(WP_PLUGIN_DIR . '/' . self::SLUG . '/' . $f);
        }
        @rmdir(WP_PLUGIN_DIR . '/' . self::SLUG);
        unset($_POST['action']);
        parent::tearDown();
    }
}
