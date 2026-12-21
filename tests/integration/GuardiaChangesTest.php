<?php

declare(strict_types=1);

namespace Tests\Integration;

use DracoInsomnis\Guardia\Changes;
use DracoInsomnis\Guardia\Digest;
use DracoInsomnis\Login\StepUp;

require_once ABSPATH . 'wp-admin/includes/admin.php';
require_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';

/** The record of what changed the code and the privileged accounts (docs/adr/0024, step 1). */
final class GuardiaChangesTest extends TestCase
{
    private const SLUG = 'draco-t-change';

    protected function setUp(): void
    {
        parent::setUp();
        global $wpdb;
        Changes::close();
        Changes::ensure();
        $wpdb->query('TRUNCATE TABLE ' . Changes::table());
        delete_option(Changes::OPTION_SEAL);
        wp_clear_scheduled_hook(Changes::HOOK);
        $this->clean();
    }

    protected function tearDown(): void
    {
        $this->clean();
        unset($GLOBALS['pagenow']);
        parent::tearDown();
    }

    private function clean(): void
    {
        foreach ([WP_PLUGIN_DIR . '/' . self::SLUG, get_theme_root() . '/' . self::SLUG] as $dir) {
            if (is_dir($dir)) {
                foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST) as $f) {
                    $f->isDir() ? rmdir($f->getPathname()) : unlink($f->getPathname());
                }
                rmdir($dir);
            }
        }
        wp_clean_plugins_cache();
        wp_clean_themes_cache();
    }

    private function admin(bool $confirmed = true): \WP_User
    {
        update_option('draco_mfa_enabled', 'yes');
        $a = $this->user('administrator');
        Changes::close();
        $GLOBALS['wpdb']->query('TRUNCATE TABLE ' . Changes::table());
        delete_option(Changes::OPTION_SEAL);
        wp_set_current_user($a->ID);
        if ($confirmed) {
            StepUp::openNow($a->ID, 'passkey');
        }

        return $a;
    }

    private function zip(string $version, bool $good = true): string
    {
        $file = get_temp_dir() . self::SLUG . '-' . $version . '-' . wp_generate_password(6, false) . '.zip';
        $z = new \ZipArchive();
        $z->open($file, \ZipArchive::CREATE);
        $z->addFromString(self::SLUG . '/main.php', $good ? "<?php\n/* Plugin Name: Draco T\n * Version: $version */\n" : 'no plugin here');
        $z->addFromString(self::SLUG . '/inc/x.js', 'x' . $version);
        $z->close();

        return $file;
    }

    /** @return true|\WP_Error|null|false */
    private function install(string $zip, bool $overwrite = false)
    {
        $u = new \Plugin_Upgrader(new \Automatic_Upgrader_Skin());
        $level = ob_get_level();
        $r = $u->install($zip, ['overwrite_package' => $overwrite]);
        while (ob_get_level() > $level) {
            ob_end_clean(); // WordPress leaves one open when an install fails
        }
        @unlink($zip);

        return $r;
    }

    /** @return array<string, mixed> */
    private function last(): array
    {
        return Changes::recent(1)[0] ?? [];
    }

    private function onDisk(): string
    {
        return Digest::of(WP_PLUGIN_DIR . '/' . self::SLUG, microtime(true) + 10)['digest'] ?? '';
    }

    public function test_an_install_with_the_passkey(): void
    {
        $a = $this->admin();
        $this->assertTrue($this->install($this->zip('1.0')));
        $row = $this->last();
        $this->assertSame(Changes::PENDING, $row['state'], 'not complete until the request ends');
        $this->assertNotFalse(wp_next_scheduled(Changes::HOOK), 'in case it dies before');
        Changes::close();
        $row = $this->last();
        $this->assertSame(['plugin', 'install', self::SLUG, '', '1.0', Changes::DONE], [$row['kind'], $row['op'], $row['target'], $row['version_before'], $row['version_after'], $row['state']]);
        $this->assertSame([(string) $a->ID, $a->user_login, 'passkey'], [(string) $row['user_id'], $row['user_login'], $row['confirmed_with']]);
        $this->assertSame(16, strlen($row['confirmation']));
        $this->assertSame($this->onDisk(), $row['digest']);
        $this->assertSame(2, (int) $row['files']);
        $this->assertFalse(wp_next_scheduled(Changes::HOOK));
    }

    public function test_replacing_it_says_the_version_it_had(): void
    {
        $this->admin();
        $this->install($this->zip('1.0'));
        Changes::close();
        $old = $this->last()['digest'];
        $this->assertTrue($this->install($this->zip('0.9'), true));
        Changes::close();
        $row = $this->last();
        $this->assertSame(['1.0', '0.9'], [$row['version_before'], $row['version_after']], 'a downgrade can be told');
        $this->assertNotSame($old, $row['digest']);
        $this->assertCount(2, Changes::recent());
    }

    public function test_a_package_that_is_not_installed_leaves_no_row(): void
    {
        $this->admin();
        $this->assertNotTrue($this->install($this->zip('1.0', false)));
        $this->install($this->zip('1.0'));
        Changes::close();
        $this->assertCount(1, Changes::recent());
        $this->assertNotTrue($this->install($this->zip('1.1')), 'the folder exists and nobody said to replace it');
        Changes::close();
        $this->assertCount(1, Changes::recent());
    }

    public function test_several_things_under_one_confirmation(): void
    {
        $this->admin();
        $this->install($this->zip('1.0'));
        $this->assertNull(activate_plugin(self::SLUG . '/main.php'));
        deactivate_plugins(self::SLUG . '/main.php');
        $this->assertTrue(delete_plugins([self::SLUG . '/main.php']));
        Changes::close();
        $rows = array_reverse(Changes::recent());
        $this->assertSame(['install', 'activate', 'delete'], array_column($rows, 'op'));
        $this->assertCount(1, array_unique(array_column($rows, 'confirmation')));
        $this->assertSame([Changes::GONE, Changes::GONE, Changes::DONE], array_column($rows, 'state'), 'deleted before the request ended');
        $this->assertSame('1.0', $rows[2]['version_before']);
    }

    public function test_another_confirmation_has_another_id(): void
    {
        $a = $this->admin();
        $one = StepUp::confirmation();
        StepUp::openNow($a->ID, 'app');
        $two = StepUp::confirmation();
        $this->assertSame(['passkey', 'app'], [$one['how'] ?? '', $two['how'] ?? '']);
        $this->assertNotSame($one['id'] ?? '', $two['id'] ?? '');
    }

    public function test_without_a_confirmation_it_says_so(): void
    {
        $this->admin(false);
        $this->install($this->zip('1.0'));
        Changes::close();
        $this->assertSame(['', ''], [$this->last()['confirmed_with'], $this->last()['confirmation']]);

        $a = $this->admin();
        update_option(StepUp::OPTION, 'no');
        $this->assertNull(StepUp::confirmation(), 'switched off');
        update_option(StepUp::OPTION, 'yes');
        $this->assertNotNull(StepUp::confirmation());
        wp_set_current_user($this->user('administrator')->ID);
        $this->assertNull(StepUp::confirmation(), 'somebody else\'s window');
        wp_set_current_user(0);
        $this->assertNull(StepUp::confirmation(), 'nobody logged in');
        wp_set_current_user($a->ID);
        add_filter('wp_doing_cron', '__return_true');
        $this->assertNull(StepUp::confirmation(), 'a scheduled task');
        $this->assertSame('cron', Changes::via());
    }

    public function test_a_long_request_keeps_the_confirmation_it_began_with(): void
    {
        $a = $this->admin();
        StepUp::gate();
        $c = StepUp::confirmation();
        delete_user_meta($a->ID, StepUp::META_OPEN);
        $this->assertSame($c, StepUp::confirmation());
        wp_set_current_user($this->user('administrator')->ID);
        $this->assertNull(StepUp::confirmation(), 'but nobody else');
    }

    public function test_a_theme(): void
    {
        $this->admin();
        $was = get_stylesheet();
        $dir = get_theme_root() . '/' . self::SLUG;
        mkdir($dir);
        file_put_contents($dir . '/style.css', "/*\nTheme Name: Draco T\nVersion: 2.1\n*/");
        file_put_contents($dir . '/index.php', '<?php // t');
        wp_clean_themes_cache();
        try {
            switch_theme(self::SLUG);
            Changes::close();
        } finally {
            switch_theme($was);
        }
        Changes::close();
        $rows = array_reverse(Changes::recent());
        $this->assertSame(['theme', 'activate', self::SLUG, '2.1', Changes::DONE], [$rows[0]['kind'], $rows[0]['op'], $rows[0]['target'], $rows[0]['version_after'], $rows[0]['state']]);
        $this->assertTrue(delete_theme(self::SLUG));
        Changes::close();
        $this->assertSame(['delete', self::SLUG, '2.1'], [$this->last()['op'], $this->last()['target'], $this->last()['version_before']]);
    }

    public function test_privileged_roles_only_and_once(): void
    {
        $this->admin();
        $u = $this->user('subscriber');
        Changes::close();
        $this->assertCount(0, Changes::recent());
        $u->set_role('administrator');
        Changes::close();
        $this->assertCount(1, Changes::recent());
        $row = $this->last();
        $this->assertSame(['user', 'role', $u->user_login, 'administrator', 'subscriber', 'administrator'], [$row['kind'], $row['op'], $row['target'], $row['detail'], $row['version_before'], $row['version_after']]);
        $u->set_role('subscriber');
        $u->add_role('editor');
        Changes::close();
        $this->assertCount(2, Changes::recent());
        $this->assertSame('editor,subscriber', $this->last()['version_after']);
    }

    /** @param array<string, string> $post */
    private function edit(array $post, ?string $content, string $page = 'plugin-editor.php'): void
    {
        $_SERVER['REQUEST_METHOD'] = 'POST';
        $_POST = $post;
        $GLOBALS['pagenow'] = $page;
        Changes::editorOpen();
        if ($content !== null) {
            file_put_contents(WP_PLUGIN_DIR . '/' . self::SLUG . '/main.php', $content);
        }
        Changes::close();
    }

    public function test_the_file_editor(): void
    {
        $this->admin();
        $this->install($this->zip('1.0'));
        Changes::close();
        $post = ['plugin' => self::SLUG . '/main.php', 'file' => self::SLUG . '/main.php'];
        $this->edit($post, null);
        $this->assertCount(1, Changes::recent(), 'not saved, or undone by WordPress: no row');
        $this->edit($post, "<?php\n/* Plugin Name: Draco T\n * Version: 1.0 */ // edited");
        $row = $this->last();
        $this->assertSame(['edit', self::SLUG, self::SLUG . '/main.php', 'passkey'], [$row['op'], $row['target'], $row['detail'], $row['confirmed_with']]);
        $this->assertSame($this->onDisk(), $row['digest']);

        $before = count(Changes::recent());
        $this->edit(['file' => self::SLUG . '/../' . self::SLUG . '/main.php', 'plugin' => 'akismet/akismet.php'], '<?php // 1');
        $this->edit($post, '<?php // 2', 'index.php');
        wp_set_current_user($this->user('subscriber')->ID);
        $this->edit($post, '<?php // 3');
        $this->assertCount($before, Changes::recent(), 'another plugin\'s file, another page, or someone who may not edit');
    }

    public function test_the_scheduled_task_completes_what_was_left(): void
    {
        global $wpdb;
        $this->admin();
        $this->install($this->zip('1.0'));
        Changes::later();
        $this->assertSame(Changes::PENDING, $this->last()['state'], 'too young: its request may be working');
        $wpdb->query('UPDATE ' . Changes::table() . " SET ran_at = '2020-01-01 00:00:00'");
        Changes::later();
        $this->assertSame(Changes::DONE, $this->last()['state']);
        $this->assertSame($this->onDisk(), $this->last()['digest']);
        Changes::close();
        $this->assertSame(1, Changes::verify()['sealed'], 'completed once');
    }

    public function test_the_record_is_sealed(): void
    {
        global $wpdb;
        $this->admin();
        $this->install($this->zip('1.0'));
        $this->install($this->zip('1.1'), true);
        $this->install($this->zip('1.2'), true);
        Changes::close();
        $ok = Changes::verify();
        $this->assertSame([3, 0, true], [$ok['sealed'], $ok['broken'], $ok['head_ok']]);
        $ids = array_reverse(array_column(Changes::recent(), 'id'));
        $t = Changes::table();

        $wpdb->query("UPDATE $t SET confirmed_with = 'app' WHERE id = {$ids[1]}");
        $this->assertSame((int) $ids[1], Changes::verify()['broken'], 'an edited row');
        $wpdb->query("UPDATE $t SET confirmed_with = 'passkey' WHERE id = {$ids[1]}");
        $this->assertSame(0, Changes::verify()['broken']);
        $wpdb->query("DELETE FROM $t WHERE id = {$ids[1]}");
        $this->assertSame((int) $ids[2], Changes::verify()['broken'], 'a deleted row');
        $wpdb->query("DELETE FROM $t WHERE id = {$ids[2]}");
        $this->assertFalse(Changes::verify()['head_ok'], 'the last ones deleted');
    }

    public function test_the_deletion_of_draco_does_not_bring_the_table_back(): void
    {
        $this->admin();
        do_action('deleted_plugin', plugin_basename(DRACO_INSOMNIS_FILE), true);
        do_action('deleted_plugin', self::SLUG . '/main.php', false);
        Changes::close();
        $this->assertCount(0, Changes::recent());
    }

    public function test_a_wordpress_update(): void
    {
        remove_action('_core_updated_successfully', '_redirect_to_about_wordpress');
        do_action('_core_updated_successfully', '99.1');
        Changes::close();
        $row = $this->last();
        $this->assertSame(['core', 'update', $GLOBALS['wp_version'], '99.1', Changes::DONE, ''], [$row['kind'], $row['op'], $row['version_before'], $row['version_after'], $row['state'], $row['user_login']]);
    }
}
