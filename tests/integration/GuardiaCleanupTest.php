<?php
declare(strict_types=1);

namespace Tests\Integration;

use DracoInsomnis\Guardia\Approval;
use DracoInsomnis\Guardia\DbClean;
use DracoInsomnis\Guardia\Diff;
use DracoInsomnis\Guardia\PluginCheck;
use DracoInsomnis\Guardia\PluginReplace;
use DracoInsomnis\Guardia\Quarantine;
use DracoInsomnis\Guardia\Remediation;
use DracoInsomnis\Guardia\Requests;
use DracoInsomnis\Guardia\Scanner;
use DracoInsomnis\Guardia\Store;
use DracoInsomnis\Guardia\Switches;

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
        if (!function_exists('deactivate_plugins')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }
        deactivate_plugins(self::SLUG . '/' . self::SLUG . '.php', true);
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

    /** A post whose stored content is exactly $content (kses would strip scripts on the way in). */
    private function post(string $content): int
    {
        global $wpdb;
        $id = (int) wp_insert_post(['post_title' => 'Hello', 'post_status' => 'publish', 'post_type' => 'page', 'post_content' => 'x']);
        $wpdb->update($wpdb->posts, ['post_content' => $content], ['ID' => $id]);
        clean_post_cache($id);

        return $id;
    }

    public function test_injected_code_in_a_post_and_a_widget_is_removed_and_can_be_put_back(): void
    {
        Scanner::run();
        $bad = '<script>eval(atob("ZG9jdW1lbnQubG9jYXRpb249Imh0dHBzOi8vZXZpbC5leGFtcGxlIg=="))</script>';
        $ga = '<script async src="https://www.googletagmanager.com/gtag/js?id=G-1"></script>';
        $postId = $this->post('<p>Hello</p>' . $bad . $ga);
        $frame = '<iframe src="https://spam.example/" width="1" height="1"></iframe>';
        update_option('widget_text', [2 => ['title' => 'Hi', 'text' => '<p>Welcome</p>' . $frame, 'filter' => true], '_multiwidget' => 1]);
        $last = Scanner::run();
        $this->assertSame(2, (int) ($last['events'][Diff::NEW] ?? 0));
        $post = Store::idOf(Diff::DB . '|post-' . $postId);
        $widget = Store::idOf(Diff::DB . '|option-widget_text');
        $this->assertGreaterThan(0, $post);
        $this->assertGreaterThan(0, $widget);
        $this->assertSame([$bad], array_column(DbClean::preview('post-' . $postId), 'fragment'), 'the analytics tag is not listed');
        $uid = $this->admin();

        $this->assertSame(Quarantine::OK, DbClean::run($post, $uid));
        $this->assertSame('<p>Hello</p>' . $ga, get_post($postId)->post_content);
        $this->assertSame(Quarantine::OK, DbClean::run($widget, $uid));
        $w = get_option('widget_text');
        $this->assertSame('<p>Welcome</p>', $w[2]['text']);
        $this->assertSame('Hi', $w[2]['title'], 'the rest of the widget stays');
        $this->assertSame(Remediation::QUARANTINED, (string) Store::item($post)['remediation']);
        $entries = array_values(array_filter(Quarantine::entries(), static fn (array $e): bool => (string) $e['kind'] === Diff::DB));
        $this->assertCount(2, $entries);

        $last = Scanner::run();
        $this->assertSame(0, (int) ($last['events'][Diff::GONE] ?? 0), 'cleaned by an administrator: not «gone»');
        $this->assertSame(1, (int) ($last['events'][Diff::NEW] ?? 0), 'only the administrator this test made');
        $this->assertSame(Remediation::QUARANTINED, (string) Store::item($widget)['remediation']);

        $byKey = array_column($entries, 'name', 'key');
        $this->assertSame(Quarantine::OK, Quarantine::restore((string) $byKey['post-' . $postId], $uid));
        $this->assertSame('<p>Hello</p>' . $bad . $ga, get_post($postId)->post_content);
        $this->assertSame(Remediation::NONE, (string) Store::item($post)['remediation']);

        // Someone edits the widget after the cleaning: putting the old text back would undo their work.
        $w[2]['text'] = '<p>Welcome, edited</p>';
        update_option('widget_text', $w);
        $this->assertSame(Quarantine::TAKEN, Quarantine::restore((string) $byKey['option-widget_text'], $uid));
        $this->assertSame(Quarantine::OK, Quarantine::delete((string) $byKey['option-widget_text'], $uid), 'its copy can still go for good');
        delete_option('widget_text');
        wp_delete_post($postId, true);
    }

    public function test_cleaning_refuses_code_that_changed_since_the_scan(): void
    {
        Scanner::run();
        $postId = $this->post('<script>eval("a")</script>');
        Scanner::run();
        $item = Store::idOf(Diff::DB . '|post-' . $postId);
        global $wpdb;
        $wpdb->update($wpdb->posts, ['post_content' => '<script>eval("b")</script>'], ['ID' => $postId]);
        $this->assertSame(DbClean::CHANGED, DbClean::run($item, $this->admin()));
        $this->assertSame('<script>eval("b")</script>', get_post($postId)->post_content);
        wp_delete_post($postId, true);
    }

    public function test_the_site_address_is_reported_and_never_changed(): void
    {
        Scanner::run();
        $was = get_option('home');
        update_option('home', 'https://spam.example');
        $last = Scanner::run();
        update_option('home', $was);
        $this->assertSame(1, (int) ($last['events'][Diff::CHANGED] ?? 0));
        $id = Store::idOf(Diff::DB . '|option-home');
        $item = (array) Store::item($id);
        $this->assertStringStartsWith('address:', (string) $item['fingerprint']);
        $this->assertSame([], Remediation::allowed(Diff::DB, (string) $item['fingerprint'], (string) $item['state'], (string) $item['remediation']));
        $this->assertSame(Quarantine::NOT_ALLOWED, DbClean::run($id, $this->admin()));
        $changed = array_values(array_filter(Store::findings(), static fn (array $f): bool => (string) $f['kind'] === Diff::DB));
        $this->assertSame(Diff::HIGH, $changed[0]['severity']);
    }

    public function test_administrator_rights_are_removed_given_back_and_a_new_promotion_is_a_reappearance(): void
    {
        $me = $this->user('administrator');
        $other = $this->user('administrator');
        wp_set_current_user($me->ID);
        Scanner::run();
        $item = Store::idOf(Diff::ADMIN . '|' . strtolower($other->user_login));
        $mine = Store::idOf(Diff::ADMIN . '|' . strtolower($me->user_login));
        $this->assertSame(Switches::OWN, Switches::run($mine, Remediation::REVOKE_ADMIN, $me->ID));
        \WP_Session_Tokens::get_instance($other->ID)->create(time() + HOUR_IN_SECONDS);

        $this->assertSame(Switches::OK, Switches::run($item, Remediation::REVOKE_ADMIN, $me->ID));
        $after = new \WP_User($other->ID);
        $this->assertSame([], array_values($after->roles), 'no role left');
        $this->assertSame(0, count(\WP_Session_Tokens::get_instance($other->ID)->get_all()), 'logged out everywhere');
        $this->assertSame(['administrator'], get_user_meta($other->ID, Switches::META_ROLES, true));
        $this->assertSame([Remediation::RESTORE_ADMIN], Remediation::allowed(Diff::ADMIN, '', Diff::MISSING, (string) Store::item($item)['remediation']));
        $this->assertCount(1, array_filter(Store::switchedOff(), static fn (array $r): bool => (int) $r['item_id'] === $item));
        $last = Scanner::run();
        $this->assertSame(0, (int) ($last['events'][Diff::GONE] ?? 0));

        $this->assertSame(Switches::OK, Switches::run($item, Remediation::RESTORE_ADMIN, $me->ID));
        $this->assertSame(['administrator'], array_values((new \WP_User($other->ID))->roles));
        $this->assertSame('', get_user_meta($other->ID, Switches::META_ROLES, true));
        $last = Scanner::run();
        $this->assertSame(0, (int) ($last['events'][Diff::BACK] ?? 0), 'given back by Draco: not a reappearance');

        $this->assertSame(Switches::OK, Switches::run($item, Remediation::REVOKE_ADMIN, $me->ID));
        (new \WP_User($other->ID))->set_role('administrator');
        $last = Scanner::run();
        $this->assertSame(1, (int) ($last['events'][Diff::BACK] ?? 0), 'made administrator again by someone else');
        $this->assertSame(Remediation::NONE, (string) Store::item($item)['remediation']);
    }

    public function test_the_last_administrator_keeps_its_rights(): void
    {
        $last = $this->user('administrator');
        $actor = $this->user('editor');
        $others = get_users(['role' => 'administrator', 'exclude' => [$last->ID]]);
        $this->assertSame(Switches::OK, Switches::canRevoke((string) $last->user_login, $actor->ID));
        foreach ($others as $u) {
            $u->set_role('editor');
        }
        try {
            $this->assertSame(Switches::LAST, Switches::canRevoke((string) $last->user_login, $actor->ID));
        } finally {
            foreach ($others as $u) {
                $u->set_role('administrator');
            }
        }
    }

    public function test_a_plugin_is_deactivated_without_its_code_and_activated_again(): void
    {
        $file = self::SLUG . '/' . self::SLUG . '.php';
        file_put_contents(WP_PLUGIN_DIR . '/' . $file, self::MAIN . "register_deactivation_hook(__FILE__, static function () { update_option('draco_fake_deactivation_ran', 1); });\n");
        $this->assertNull(activate_plugin($file));
        $me = $this->admin();
        Scanner::run();
        $item = Store::idOf(Diff::PLUGIN . '|' . $file);
        $this->assertSame(Switches::OK, Switches::run($item, Remediation::DEACTIVATE_PLUGIN, $me));
        $this->assertFalse(is_plugin_active($file));
        $this->assertFalse(get_option('draco_fake_deactivation_ran', false), 'its own deactivation code did not run');
        $this->assertSame(Switches::OK, Switches::run($item, Remediation::ACTIVATE_PLUGIN, $me));
        $this->assertTrue(is_plugin_active($file));
        $this->assertTrue(Switches::protectedPlugin(plugin_basename(DRACO_INSOMNIS_FILE)), 'Draco does not switch itself off');
        $this->assertFalse(Switches::protectedPlugin($file));
    }

    public function test_a_task_without_code_is_unscheduled_and_scheduled_again(): void
    {
        $hook = 'draco_test_orphan_task';
        wp_schedule_event(time() + 3600, 'daily', $hook, ['a']);
        wp_schedule_single_event(time() + 7200, $hook, ['b']);
        $me = $this->admin();
        Scanner::run();
        $item = Store::idOf(Diff::CRON . '|' . $hook);
        $this->assertGreaterThan(0, $item);
        $this->assertSame(Switches::OK, Switches::run($item, Remediation::UNSCHEDULE, $me));
        $this->assertFalse(wp_next_scheduled($hook, ['a']));
        $this->assertFalse(wp_next_scheduled($hook, ['b']));
        $this->assertSame(Switches::OK, Switches::run($item, Remediation::RESCHEDULE, $me));
        $this->assertNotFalse(wp_next_scheduled($hook, ['a']));
        $this->assertSame('daily', wp_get_schedule($hook, ['a']));
        $this->assertNotFalse(wp_next_scheduled($hook, ['b']));
        wp_unschedule_hook($hook);
    }

    public function test_the_record_is_sealed_and_an_edited_or_removed_entry_shows(): void
    {
        global $wpdb;
        Scanner::run();
        file_put_contents(WP_PLUGIN_DIR . '/' . self::SLUG . '/x.php', "<?php echo 1;\n");
        Scanner::run();
        $uid = $this->admin();
        $this->assertSame(Quarantine::OK, Quarantine::put($this->itemId('x.php'), $uid));
        $v = Store::verifySeal();
        $this->assertGreaterThan(2, $v['sealed']);
        $this->assertSame(0, $v['broken']);
        $this->assertTrue($v['head_ok']);
        $this->assertSame(Store::seal(), $v['last']);

        // The action's line in Draco's log carries a copy of the seal.
        $logged = (string) $wpdb->get_var($wpdb->prepare('SELECT fields FROM %i WHERE endpoint = %s ORDER BY id DESC LIMIT 1', \DracoInsomnis\Shield\Store::events(), 'guardia:quarantine'));
        $this->assertSame(substr(Store::seal(), 0, 16), (string) (json_decode($logged, true)['seal'] ?? ''));

        $obs = $wpdb->prefix . 'draco_guardia_observations';
        $ids = array_map('intval', (array) $wpdb->get_col("SELECT id FROM {$obs} ORDER BY id"));
        $wpdb->update($obs, ['details' => 'nothing to see'], ['id' => $ids[1]]);
        $this->assertSame($ids[1], Store::verifySeal()['broken'], 'an edited entry');

        $wpdb->query($wpdb->prepare('DELETE FROM %i WHERE id = %d', $obs, $ids[1]));
        $this->assertSame($ids[2], Store::verifySeal()['broken'], 'a deleted entry: the next one no longer follows');

        Store::reset();
        Scanner::run();
        $v = Store::verifySeal();
        $this->assertSame(0, $v['broken'], 'emptying Guardia starts a new chain');
        $this->assertTrue($v['head_ok']);
        $wpdb->query($wpdb->prepare('DELETE FROM %i ORDER BY id DESC LIMIT 1', $obs));
        $this->assertFalse(Store::verifySeal()['head_ok'], 'the last entry removed');
        $this->assertSame(1, (int) $wpdb->get_var($wpdb->prepare('SELECT COUNT(*) FROM %i WHERE endpoint = %s', \DracoInsomnis\Shield\Store::events(), 'guardia:reset')));
    }

    public function test_with_the_second_administrator_on_what_cannot_be_undone_waits_for_another_one(): void
    {
        $a = $this->user('administrator');
        $b = $this->user('administrator');
        $c = $this->user('administrator');
        $this->assertFalse(Requests::needed(Remediation::DELETE), 'off by default');
        update_option(Requests::OPTION_ON, 'yes');
        $this->assertTrue(Requests::needed(Remediation::DELETE));
        $this->assertFalse(Requests::needed(Remediation::QUARANTINE), 'what can be undone does not wait');

        // A asks to delete a quarantined file for good; B and C get an e-mail.
        wp_set_current_user($a->ID);
        Scanner::run();
        file_put_contents(WP_PLUGIN_DIR . '/' . self::SLUG . '/x.php', "<?php echo 1;\n");
        Scanner::run();
        $this->assertSame(Quarantine::OK, Quarantine::put($this->itemId('x.php'), $a->ID));
        $name = (string) Quarantine::entries()[0]['name'];
        $this->mails = [];
        $this->assertSame(Requests::REQUESTED, Requests::ask(Remediation::DELETE, $name, 'draco-fake/x.php', $a));
        $this->assertSame(Approval::DUPLICATE, Requests::ask(Remediation::DELETE, $name, 'draco-fake/x.php', $a));
        $this->assertCount(1, $this->mailsTo($b->user_email));
        $this->assertCount(1, $this->mailsTo($c->user_email));
        $this->assertCount(0, $this->mailsTo($a->user_email));
        $id = (string) array_key_first(Requests::all());

        $this->assertSame(Approval::OWN, Requests::approve($id, $a, ''));
        $this->assertNotNull(Quarantine::entry($name), 'not deleted by the one who asked');
        $this->assertSame(Requests::APPROVED, Requests::approve($id, $b, ''));
        $this->assertNull(Quarantine::entry($name), 'deleted at the approval');
        $this->assertSame(Approval::GONE, Requests::approve($id, $c, ''), 'once');
        global $wpdb;
        $log = json_decode((string) $wpdb->get_var($wpdb->prepare('SELECT fields FROM %i WHERE endpoint = %s ORDER BY id DESC LIMIT 1', \DracoInsomnis\Shield\Store::events(), 'guardia:approved')), true);
        $this->assertSame([(string) $a->ID, (string) $b->ID, 'ok'], [$log['asked_by'], $log['user'], $log['result']], 'both names in the log');

        // Removing C's rights, approved by B.
        $item = Store::idOf(Diff::ADMIN . '|' . strtolower($c->user_login));
        $this->assertSame(Requests::REQUESTED, Requests::ask(Remediation::REVOKE_ADMIN, (string) $item, $c->user_login, $a));
        $this->assertContains('administrator', (new \WP_User($c->ID))->roles, 'nothing happens before the approval');
        $this->assertSame(Requests::APPROVED, Requests::approve((string) array_key_first(Requests::all()), $b, ''));
        $this->assertSame([], array_values((new \WP_User($c->ID))->roles));

        // Switching the setting off also waits; withdrawing is possible; a day later the request is gone.
        $this->assertSame(Requests::REQUESTED, Requests::ask(Approval::SWITCH_OFF, '', '', $a));
        $this->assertSame(Requests::WITHDRAWN, Requests::withdraw((string) array_key_first(Requests::all()), $a));
        $this->assertTrue(Requests::on());
        Requests::ask(Approval::SWITCH_OFF, '', '', $a);
        $all = get_option(Requests::OPTION);
        $all[array_key_first($all)]['at'] = time() - Approval::TTL;
        update_option(Requests::OPTION, $all);
        $this->assertSame([], Requests::all());
        Requests::ask(Approval::SWITCH_OFF, '', '', $a);
        $this->assertSame(Requests::APPROVED, Requests::approve((string) array_key_first(Requests::all()), $b, ''));
        $this->assertFalse(Requests::on());
    }

    public function test_approving_asks_for_the_code_when_the_two_step_login_applies(): void
    {
        $a = $this->user('administrator');
        $b = $this->user('administrator');
        update_option(Requests::OPTION_ON, 'yes');
        update_option('draco_mfa_enabled', 'yes');
        update_option('draco_mfa_who', 'admins');
        if (!\DracoInsomnis\Guardia\Confirm::needed($b)) {
            $this->markTestSkipped('two-step login does not apply to administrators with these settings');
        }
        Requests::ask(Approval::SWITCH_OFF, '', '', $a);
        $id = (string) array_key_first(Requests::all());
        $this->mails = [];
        $this->assertSame(\DracoInsomnis\Guardia\Confirm::SENT, Requests::approve($id, $b, ''));
        $this->assertTrue(Requests::on(), 'not before the code');
        $this->assertCount(1, $this->mailsTo($b->user_email), 'the code went to the one approving');
        // The code itself is only kept as a hash: put a known one in its place.
        set_transient('draco_guardia_code_guardia_approve_' . $b->ID, ['subject' => $id, 'hash' => \DracoInsomnis\Login\Challenge::hash('123456'), 'tries' => 0], 900);
        $this->assertSame(\DracoInsomnis\Guardia\Confirm::WRONG, Requests::approve($id, $b, '654321'));
        $this->assertTrue(Requests::on());
        $this->assertSame(Requests::APPROVED, Requests::approve($id, $b, '123456'));
        $this->assertFalse(Requests::on());
    }
}
