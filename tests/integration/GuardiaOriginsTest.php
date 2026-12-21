<?php

declare(strict_types=1);

namespace Tests\Integration;

use DracoInsomnis\Guardia\Admin;
use DracoInsomnis\Guardia\Changes;
use DracoInsomnis\Guardia\Diff;
use DracoInsomnis\Guardia\Origin;
use DracoInsomnis\Guardia\Origins;
use DracoInsomnis\Guardia\PluginCheck;
use DracoInsomnis\Guardia\Scanner;
use DracoInsomnis\Guardia\Seal;
use DracoInsomnis\Guardia\Store;
use DracoInsomnis\Login\Challenge;
use DracoInsomnis\Login\StepUp;

require_once ABSPATH . 'wp-admin/includes/admin.php';
require_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';

/** Whether each change was confirmed, automatic or neither, from the scan to the e-mail (docs/adr/0024, step 2). */
final class GuardiaOriginsTest extends TestCase
{
    private const SLUG = 'draco-t-origin';
    private const FILE = self::SLUG . '/main.php';
    private const ID = 'plugin|' . self::FILE;

    /** @var array<string, string>|null path => content of the release wordpress.org has; null: it has none */
    private ?array $release = null;

    protected function setUp(): void
    {
        parent::setUp();
        global $wpdb;
        Changes::close();
        Changes::ensure();
        $wpdb->query('TRUNCATE TABLE ' . Changes::table());
        delete_option(Changes::OPTION_SEAL);
        delete_option(Changes::OPTION_PRUNED);
        Store::ensure();
        Store::reset();
        $this->clean();
        update_option('draco_mfa_enabled', 'yes');
        update_option('draco_guardia_alerts', 'yes');
        add_filter('pre_http_request', [$this, 'http'], 5, 3);
    }

    protected function tearDown(): void
    {
        remove_filter('pre_http_request', [$this, 'http'], 5);
        remove_filter('wp_doing_cron', '__return_true');
        $this->clean();
        Store::reset();
        $_POST = $_GET = $_REQUEST = [];
        parent::tearDown();
    }

    /**
     * @param mixed $r
     * @param array<string, mixed> $args
     * @return mixed
     */
    public function http($r, $args, string $url)
    {
        if ($this->release === null || !str_contains($url, '/plugin-checksums/' . self::SLUG . '/')) {
            return ['response' => ['code' => 404, 'message' => ''], 'body' => '', 'headers' => [], 'cookies' => []];
        }
        $files = array_map(static fn (string $c): array => ['md5' => md5($c), 'sha256' => hash('sha256', $c)], $this->release);

        return ['response' => ['code' => 200, 'message' => ''], 'body' => (string) wp_json_encode(['plugin' => self::SLUG, 'version' => '1', 'source' => 'https://plugins.svn.wordpress.org/' . self::SLUG . '/tags/1/', 'files' => $files]), 'headers' => [], 'cookies' => []];
    }

    private function clean(): void
    {
        update_option('active_plugins', array_values(array_diff((array) get_option('active_plugins', []), [self::FILE])));
        $dir = WP_PLUGIN_DIR . '/' . self::SLUG;
        if (is_dir($dir)) {
            foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST) as $f) {
                $f->isDir() ? rmdir($f->getPathname()) : unlink($f->getPathname());
            }
            rmdir($dir);
        }
        foreach ((array) glob(wp_upload_dir()['basedir'] . '/draco-insomnis/plugin-' . self::SLUG . '@*') as $f) {
            unlink((string) $f);
        }
        wp_clean_plugins_cache();
        PluginCheck::flush();
    }

    /** @return array<string, string> */
    private static function files(string $version, string $extra = ''): array
    {
        return ['main.php' => "<?php\n/* Plugin Name: Draco O\n * Version: $version */\n", 'inc/x.php' => "<?php // $version\n$extra"];
    }

    /**
     * By FTP: nothing in WordPress hears of it.
     *
     * @param array<string, string> $files
     */
    private function ftp(array $files): void
    {
        foreach ($files as $path => $content) {
            wp_mkdir_p(dirname(WP_PLUGIN_DIR . '/' . self::SLUG . '/' . $path));
            file_put_contents(WP_PLUGIN_DIR . '/' . self::SLUG . '/' . $path, $content);
        }
        wp_clean_plugins_cache();
        PluginCheck::flush();
    }

    private function activeInDatabase(): void
    {
        update_option('active_plugins', array_merge((array) get_option('active_plugins', []), [self::FILE]));
    }

    /**
     * From a package, through WordPress.
     *
     * @param array<string, string> $files
     */
    private function package(array $files): void
    {
        $file = get_temp_dir() . self::SLUG . '-' . wp_generate_password(6, false) . '.zip';
        $z = new \ZipArchive();
        $z->open($file, \ZipArchive::CREATE);
        foreach ($files as $path => $content) {
            $z->addFromString(self::SLUG . '/' . $path, $content);
        }
        $z->close();
        $level = ob_get_level();
        $this->assertTrue((new \Plugin_Upgrader(new \Automatic_Upgrader_Skin()))->install($file, ['overwrite_package' => true]));
        while (ob_get_level() > $level) {
            ob_end_clean();
        }
        @unlink($file);
        Changes::close();
        wp_clean_plugins_cache();
        PluginCheck::flush();
    }

    private function admin(bool $confirmed = true): \WP_User
    {
        $a = $this->user('administrator');
        Changes::close(); // made by nobody logged in: the next scan tells it as «unconfirmed», as it should
        wp_set_current_user($a->ID);
        if ($confirmed) {
            StepUp::openNow($a->ID, 'passkey');
        }

        return $a;
    }

    private function scan(): void
    {
        $this->mails = [];
        $this->assertNotNull(Scanner::run());
        // What follows happens after this scan: the record is compared by the second, so wait for the next one.
        usleep((int) ((1.01 - fmod(microtime(true), 1)) * 1000000));
        update_option(Origins::OPTION_SEEN, array_map(static fn (): int => time(), Origins::seen()), false);
    }

    /** @return array<string, mixed> the newest finding about an item, with its origin */
    private function finding(string $id = self::ID): array
    {
        foreach (Origins::of(Store::findings(200)) as $f) {
            if ($f['kind'] . '|' . $f['item_key'] === $id) {
                return $f;
            }
        }

        return ['origin' => 'none', 'severity' => 'none', 'change' => null, 'mine' => null];
    }

    private function mailed(): string
    {
        return html_entity_decode(wp_strip_all_tags(implode("\n", array_column($this->mails, 'message'))), ENT_QUOTES, 'UTF-8');
    }

    /** A plugin of wordpress.org, active and in the baseline. */
    private function installed(string $version = '1.0'): void
    {
        $this->release = self::files($version);
        $this->ftp($this->release);
        $this->activeInDatabase();
        $this->scan();
    }

    public function test_1_and_2_an_update_with_the_passkey_and_a_file_edited_by_ftp_inside_the_same_minutes(): void
    {
        $this->installed();
        $a = $this->admin();
        $this->scan();
        $this->release = self::files('1.1');
        $this->package($this->release);
        $this->scan();
        $f = $this->finding();
        $this->assertSame([Origin::CONFIRMED, Diff::INFO], [$f['origin'], $f['severity']]);
        $this->assertSame([$a->user_login, 'passkey'], [$f['change']['user_login'], $f['change']['confirmed_with']]);
        $this->assertStringContainsString($a->user_login, Origins::text($f['origin'], $f['change']));
        $this->assertSame([], $this->mails, 'confirmed: no e-mail');

        $this->assertTrue(StepUp::open(), 'still inside the minutes');
        $this->ftp(['inc/x.php' => "<?php // touched\n"]);
        $this->scan();
        $f = $this->finding('plugin_file|' . self::SLUG . '/inc/x.php');
        $this->assertSame([Origin::UNCONFIRMED, Diff::HIGH], [$f['origin'], $f['severity']]);
        $this->assertStringContainsString('Changed without confirmation', $this->mailed());
        $this->assertStringContainsString('not that it is an attack', $this->mailed());
        $this->assertStringContainsString('Seal of the record of operations: ' . substr(Changes::seal(), 0, 16), $this->mailed());
        $this->assertStringNotContainsString('hacked', $this->mailed());
    }

    public function test_3_a_plugin_copied_by_ftp_while_somebody_has_just_confirmed(): void
    {
        $this->scan();
        $this->admin();
        $this->scan();
        $this->release = self::files('1.0');
        $this->ftp($this->release);
        $this->activeInDatabase();
        $this->scan();
        $f = $this->finding();
        $this->assertSame([Origin::UNCONFIRMED, Diff::MEDIUM, null], [$f['origin'], $f['severity'], $f['change']]);
        $this->assertStringContainsString('Draco O 1.0', $this->mailed());
    }

    public function test_4_an_automatic_update_and_the_same_with_one_altered_file(): void
    {
        $this->installed();
        add_filter('wp_doing_cron', '__return_true');
        $this->release = self::files('1.1');
        $this->package($this->release);
        $this->scan();
        $this->assertSame(Origin::OFFICIAL, $this->finding()['origin']);
        $this->assertSame([], $this->mails);

        $this->release = self::files('1.2');
        $this->package($this->release);
        remove_filter('wp_doing_cron', '__return_true');
        $this->ftp(['inc/x.php' => "<?php // 1.2 and something else\n"]);
        $this->scan();
        $this->assertSame([Origin::UNCONFIRMED, Diff::MEDIUM], [$this->finding()['origin'], $this->finding()['severity']]);
        $this->assertSame(Origin::UNCONFIRMED, $this->finding('plugin_file|' . self::SLUG . '/inc/x.php')['origin']);
        $this->assertNotSame([], $this->mails);
    }

    public function test_5_a_downgrade_by_ftp_to_an_official_version(): void
    {
        $this->installed('2.0');
        $this->release = self::files('1.0');
        $this->ftp($this->release);
        $this->scan();
        $this->assertSame([Origin::UNCONFIRMED, Diff::MEDIUM], [$this->finding()['origin'], $this->finding()['severity']]);
    }

    public function test_8_a_confirmed_plugin_with_dangerous_code_stays_high_and_is_told(): void
    {
        $this->installed();
        $this->admin();
        $this->scan();
        $this->release = self::files('1.1');
        $this->package($this->release + ['inc/shell.php' => '<?php eval($_POST["c"]);']);
        $this->scan();
        $f = $this->finding('plugin_file|' . self::SLUG . '/inc/shell.php');
        $this->assertSame([Origin::CONFIRMED, Diff::HIGH], [$f['origin'], $f['severity']]);
        $this->assertStringContainsString('shell.php', $this->mailed());
    }

    public function test_without_an_official_copy(): void
    {
        $this->ftp(self::files('1.0'));
        $this->activeInDatabase();
        $this->scan();
        add_filter('wp_doing_cron', '__return_true');
        $this->package(self::files('1.1'));
        remove_filter('wp_doing_cron', '__return_true');
        $this->scan();
        $this->assertSame([Origin::DECLARED, Diff::INFO], [$this->finding()['origin'], $this->finding()['severity']]);
        $this->assertStringContainsString('there is no official copy', $this->mailed(), 'listed, whatever its level');

        $a = $this->admin(false);
        $this->package(self::files('1.2'));
        $this->scan();
        $this->assertSame(Origin::PERSON, $this->finding()['origin']);
        $this->assertStringContainsString('Done by ' . $a->user_login . ', not confirmed', $this->mailed());
    }

    /**
     * What the screen's form does, up to where it sends the browser.
     *
     * @param array<string, string> $post
     */
    private function post(array $post): string
    {
        $_POST = $post + ['_wpnonce' => wp_create_nonce('draco_guardia_admin')];
        $_REQUEST = $_POST;
        $_SERVER['REQUEST_METHOD'] = 'POST';
        $to = '';
        $stop = static function (string $url) use (&$to): string {
            $to = $url;
            throw new \RuntimeException('redirect');
        };
        add_filter('wp_redirect', $stop, 1);
        try {
            Admin::save();
        } catch (\RuntimeException) {
            // instead of exit
        } finally {
            remove_filter('wp_redirect', $stop, 1);
            $_POST = $_REQUEST = [];
        }

        return $to;
    }

    /** @param array<string, string> $get */
    private static function screen(array $get = []): string
    {
        $_GET = $get;
        ob_start();
        Admin::render();
        $_GET = [];

        return (string) ob_get_clean();
    }

    public function test_9_it_was_me(): void
    {
        $this->scan();
        $this->ftp(self::files('1.0'));
        $this->activeInDatabase();
        $this->scan();
        $a = $this->admin();
        $this->assertTrue(StepUp::open(), 'a stolen session has this too');
        $f = $this->finding();
        $this->assertTrue($f['can_mine']);

        $to = $this->post(['do' => 'mine', 'item' => (string) $f['item_id']]);
        $this->assertStringContainsString('mine=' . $f['id'], $to);
        $this->assertNull($this->finding()['mine'], 'the button alone answers for nothing');
        $html = self::screen(['mine' => (string) $f['id']]);
        $this->assertStringContainsString('Was it you?', $html);
        $this->assertStringContainsString('value="mine_confirm"', $html);
        // «inline»: WordPress moves any other notice to the top of the page, away from this form.
        $this->assertStringContainsString('class="notice notice-error inline"><p>That code is not right.', self::screen(['mine' => (string) $f['id'], 'step' => 'wrong']));
        $this->assertStringContainsString('class="notice notice-success inline"><p>2 changes are yours now.', self::screen(['mine' => '', 'step' => 'done2']));

        foreach (['', 'passkey', 'email', 'ok'] as $how) {
            $this->assertStringNotContainsString('step=done', $this->post(['do' => 'mine_confirm', 'how' => $how, 'ids' => (string) $f['id'], 'code' => '000000']));
        }
        $this->assertNull($this->finding()['mine'], 'only a session: refused');

        update_user_meta($a->ID, StepUp::META_CODE, ['hash' => Challenge::hash('123456'), 'at' => time(), 'tries' => 0]);
        $this->assertStringContainsString('step=done1', $this->post(['do' => 'mine_confirm', 'how' => 'email', 'ids' => (string) $f['id'], 'code' => '123456']));
        $f = $this->finding();
        $this->assertSame([Origin::UNCONFIRMED, $a->user_login, 'email', false], [$f['origin'], $f['mine']['who'], $f['mine']['how'], $f['can_mine']], 'the history keeps both');
        $seal = Store::verifySeal();
        $this->assertSame([0, true], [$seal['broken'], $seal['head_ok']]);

        $this->ftp(self::files('1.1'));
        $this->scan();
        $this->assertNull($this->finding()['mine'], 'a later change needs its own answer');
    }

    public function test_10_a_touched_record_confirms_nothing(): void
    {
        global $wpdb;
        $this->installed();
        $this->admin();
        $this->scan();
        $this->release = self::files('1.1');
        $this->package($this->release);
        $this->scan();
        $row = $this->finding()['change'];
        $this->assertSame(Origin::CONFIRMED, $this->finding()['origin']);
        $wpdb->update(Changes::table(), ['user_login' => 'somebody'], ['id' => $row['id']]);
        $f = $this->finding();
        $this->assertSame([Origin::UNCONFIRMED, Diff::MEDIUM, null], [$f['origin'], $f['severity'], $f['change']]);
        $this->assertStringContainsString('The record of operations was changed', self::screen());
        $wpdb->update(Changes::table(), ['user_login' => $row['user_login']], ['id' => $row['id']]);
        $this->assertSame(Origin::CONFIRMED, $this->finding()['origin']);
        $wpdb->delete(Changes::table(), ['id' => $row['id']]);
        $this->assertSame(Origin::UNCONFIRMED, $this->finding()['origin']);
    }

    public function test_11_the_first_scan_with_this_record_on_an_old_baseline(): void
    {
        global $wpdb;
        $this->installed();
        // As the version before this one left it.
        delete_option(Origins::OPTION_SEEN);
        $wpdb->delete(Store::items(), ['kind' => Diff::VERSION]);
        update_option(Store::OPTION_REVIEWED, '2026-01-01 00:00', false);
        $this->release = self::files('1.1');
        $this->ftp($this->release);
        $this->scan();
        $this->assertSame('none', $this->finding()['origin'], 'updates made since the baseline are not news');
        $this->assertSame([], $this->mails);
        $this->assertNotSame('', get_option(Store::OPTION_REVIEWED, ''), 'nothing new to review');
        $this->assertSame('1.1', Store::known()[self::ID]['fp']);
        $this->assertArrayHasKey(Origin::CORE_ID, Store::known());
        $this->release = null;
        $this->ftp(self::files('1.2'));
        $this->scan();
        $this->assertSame(Origin::UNCONFIRMED, $this->finding()['origin'], 'from the next one on it speaks');
    }

    public function test_12_an_operation_not_complete_is_looked_at_again(): void
    {
        global $wpdb;
        $this->ftp(self::files('1.0'));
        $this->activeInDatabase();
        $this->scan();
        $this->admin();
        $this->scan();
        $this->package(self::files('1.1'));
        $row = Changes::recent(1)[0];
        // As if the request had died before completing it (and nothing else had been recorded).
        $wpdb->query('DELETE FROM ' . Changes::table() . ' WHERE id <> ' . (int) $row['id']);
        $wpdb->update(Changes::table(), ['state' => Changes::PENDING, 'seq' => 0, 'seal' => '', 'digest' => '', 'finished_at' => null], ['id' => $row['id']]);
        delete_option(Changes::OPTION_SEAL);
        $this->scan();
        $this->assertSame(Origin::CHECKING, $this->finding()['origin']);
        $this->assertSame([], $this->mails);
        $wpdb->update(Changes::table(), ['ran_at' => gmdate('Y-m-d H:i:s', time() - 120)], ['id' => $row['id']]);
        update_option(Origins::OPTION_CHECKING, array_map(static fn (array $e): array => ['since' => time() - 300] + $e, get_option(Origins::OPTION_CHECKING)), false);
        $this->scan();
        $this->assertSame(Origin::CONFIRMED, $this->finding()['origin']);
        $this->assertSame([], get_option(Origins::OPTION_CHECKING));
    }

    public function test_a_new_administrator(): void
    {
        global $wpdb;
        $this->scan();
        $this->admin();
        $this->scan();
        $u = $this->user('administrator');
        Changes::close();
        $this->scan();
        $this->assertSame(Origin::CONFIRMED, $this->finding('admin|' . strtolower($u->user_login))['origin']);

        // Straight into the database.
        $v = $this->user('subscriber');
        $wpdb->update($wpdb->usermeta, ['meta_value' => serialize(['administrator' => true])], ['user_id' => $v->ID, 'meta_key' => $wpdb->prefix . 'capabilities']);
        clean_user_cache($v->ID);
        wp_cache_delete($v->ID, 'user_meta');
        $this->scan();
        $f = $this->finding('admin|' . strtolower($v->user_login));
        $this->assertSame([Origin::UNCONFIRMED, Diff::HIGH], [$f['origin'], $f['severity']]);
    }

    public function test_the_file_editor(): void
    {
        $this->installed();
        $this->admin();
        $this->scan();
        $_SERVER['REQUEST_METHOD'] = 'POST';
        $_POST = ['plugin' => self::FILE, 'file' => self::SLUG . '/inc/x.php'];
        $GLOBALS['pagenow'] = 'plugin-editor.php';
        Changes::editorOpen();
        $this->ftp(['inc/x.php' => "<?php // edited in the dashboard\n"]);
        Changes::close();
        unset($GLOBALS['pagenow']);
        $_POST = [];
        $this->scan();
        $this->assertSame(Origin::CONFIRMED, $this->finding('plugin_file|' . self::SLUG . '/inc/x.php')['origin']);
    }

    public function test_the_screen(): void
    {
        $this->scan();
        $this->ftp(self::files('1.0'));
        $this->activeInDatabase();
        $this->scan();
        $this->admin();
        $html = self::screen();
        $this->assertMatchesRegularExpression('/Without confirmation \([1-9]/', $html);
        $this->assertStringContainsString('<strong>Changed without confirmation</strong>', $html);
        $this->assertStringContainsString('value="mine"', $html);
        $this->assertStringNotContainsString('Draco is not asking for a confirmation', $html);
        $this->assertStringContainsString('Not on wordpress.org, so their files are not compared', $html, 'until step 3');
        $this->assertStringContainsString('Draco O 1.0', self::screen(['origin' => 'unconfirmed']));
        update_option(StepUp::OPTION, 'no');
        $this->assertStringContainsString('Draco is not asking for a confirmation', self::screen());
        update_option(StepUp::OPTION, 'yes');
    }

    public function test_old_rows_are_emptied_and_the_chain_holds(): void
    {
        global $wpdb;
        $this->admin();
        $this->package(self::files('1.0'));
        $this->package(self::files('1.1'));
        $t = Changes::table();
        $wpdb->query("UPDATE $t SET ran_at = '2020-01-01 00:00:00'");
        // Sealed again with that date, as if it had been written then.
        $seal = '';
        foreach ($wpdb->get_results("SELECT * FROM $t ORDER BY seq", ARRAY_A) as $r) {
            $seal = Seal::next($seal, $r, Seal::CHANGE_FIELDS);
            $wpdb->update($t, ['seal' => $seal], ['id' => $r['id']]);
        }
        update_option(Changes::OPTION_SEAL, $seal, false);
        $this->assertSame(0, Changes::prune(), 'the plugin is still there');
        $n = count(Changes::recent());
        $this->clean();
        delete_option(Changes::OPTION_PRUNED);
        $this->assertGreaterThanOrEqual(2, Changes::prune());
        $this->assertCount($n + 1, Changes::recent());
        $seal = Changes::verify();
        $this->assertSame([0, true], [$seal['broken'], $seal['head_ok']]);
        $this->assertSame('0', (string) $wpdb->get_var("SELECT COUNT(*) FROM $t WHERE state = 'emptied' AND user_login <> ''"));
        $this->assertSame(0, Changes::prune(), 'once a week');
        $wpdb->query("UPDATE $t SET detail = '' WHERE kind = 'record'");
        $this->assertGreaterThan(0, Changes::verify()['broken'], 'emptied rows need the sealed note of it');
    }
}
