<?php
declare(strict_types=1);

namespace Tests\Integration;

use DracoInsomnis\Admin\StrictMode;
use DracoInsomnis\Login\RecoveryFile;
use DracoInsomnis\Login\RecoveryFileCheck;

/** Strict mode (docs/adr/0019): Draco's settings change only after a file is uploaded to the server. */
final class StrictModeTest extends TestCase
{
    private function admin(): \WP_User
    {
        $a = $this->user('administrator');
        wp_set_current_user($a->ID);

        return $a;
    }

    /** Asks for the file and uploads it, as the person would. Returns the path. */
    private function upload(\WP_User $a, ?string $content = null): string
    {
        [, $code] = StrictMode::act('ask', $a);
        $this->assertNotSame('', $code, 'the code is shown once, right after asking');
        $req = StrictMode::request($a->ID);
        $path = RecoveryFile::folder() . RecoveryFileCheck::fileName($req['fid'], 'unlock');
        file_put_contents($path, $content ?? RecoveryFileCheck::content($code, 'unlock'));

        return $path;
    }

    protected function tearDown(): void
    {
        foreach (glob(RecoveryFile::folder() . 'draco-unlock-*.php') ?: [] as $f) {
            unlink($f);
        }
        parent::tearDown();
    }

    public function test_off_by_default(): void
    {
        $this->assertFalse(StrictMode::active());
        $this->assertSame('off', StrictMode::state());
    }

    public function test_switch_on_unlock_with_the_file_and_switch_off(): void
    {
        $a = $this->admin();
        $this->assertSame('on', StrictMode::act('on', $a)[0]);
        $this->assertTrue(StrictMode::active());
        $this->assertNotEmpty($this->mailsTo((string) $a->user_email), 'told by e-mail');
        $this->assertSame('locked', StrictMode::act('off', $a)[0], 'switching off needs the file');
        $this->assertTrue(StrictMode::active());

        $path = $this->upload($a);
        $this->assertSame('open', StrictMode::act('check', $a)[0]);
        $this->assertFileDoesNotExist($path, 'the file is deleted');
        $this->assertTrue(StrictMode::open());
        $this->assertNull(StrictMode::request($a->ID), 'one use');

        $this->assertSame('off', StrictMode::act('off', $a)[0]);
        $this->assertFalse(StrictMode::active());
    }

    public function test_the_wrong_file_does_not_unlock(): void
    {
        $a = $this->admin();
        StrictMode::act('on', $a);
        $this->upload($a, RecoveryFileCheck::content(str_repeat('ab', 32), 'unlock'));
        $this->assertSame('wrong', StrictMode::act('check', $a)[0]);
        $this->assertFalse(StrictMode::open());
        StrictMode::act('cancel', $a);
        [, $code] = StrictMode::act('ask', $a);
        $req = StrictMode::request($a->ID);
        file_put_contents(RecoveryFile::folder() . RecoveryFileCheck::fileName($req['fid'], 'unlock'), RecoveryFileCheck::content($code, 'recovery'));
        $this->assertSame('bad_content', StrictMode::act('check', $a)[0], 'a recovery ticket is not an unlock ticket');
        for ($i = 2; $i < StrictMode::MAX_TRIES; $i++) {
            StrictMode::act('check', $a);
        }
        $this->assertSame('tries', StrictMode::act('check', $a)[0]);
        $this->assertNull(StrictMode::request($a->ID));
    }

    public function test_the_window_belongs_to_the_person(): void
    {
        $a = $this->admin();
        StrictMode::act('on', $a);
        $this->upload($a);
        StrictMode::act('check', $a);
        $this->assertTrue(StrictMode::open());
        $this->admin();
        $this->assertFalse(StrictMode::open(), 'another administrator is still locked');
        wp_set_current_user($a->ID);
        StrictMode::act('lock', $a);
        $this->assertFalse(StrictMode::open(), 'locked again');
        update_user_meta($a->ID, StrictMode::META_OPEN, ['until' => time() - 1, 'session' => 'x']);
        $this->assertFalse(StrictMode::open(), 'over after 15 minutes');
    }

    public function test_only_approved_administrators(): void
    {
        $editor = $this->user('editor');
        wp_set_current_user($editor->ID);
        $this->assertSame('denied', StrictMode::act('on', $editor)[0]);
        $this->assertFalse(StrictMode::active());
    }

    public function test_what_the_gate_guards(): void
    {
        $this->assertTrue(StrictMode::guarded('admin-post.php', 'draco_waf_admin'));
        $this->assertTrue(StrictMode::guarded('admin-post.php', 'draco_passkeys_reset'));
        $this->assertFalse(StrictMode::guarded('admin-post.php', 'draco_passkeys'), 'one\'s own passkeys stay free');
        $this->assertFalse(StrictMode::guarded('admin-post.php', 'draco_login_app'));
        $this->assertFalse(StrictMode::guarded('admin-post.php', 'draco_recovery'));
        $this->assertTrue(StrictMode::guarded('plugins.php', 'deactivate'));
        $this->assertFalse(StrictMode::guarded('plugins.php', 'activate'));
    }

    public function test_draco_stays_active_while_locked(): void
    {
        $a = $this->admin();
        StrictMode::act('on', $a);
        $own = StrictMode::protectedPlugins();
        $this->assertSame([plugin_basename(DRACO_INSOMNIS_FILE)], $own);
        $old = array_merge($own, ['hello.php']);
        $this->assertSame(array_merge(['hello.php'], $own), StrictMode::keepActive(['hello.php'], $old));
        $this->assertSame(['hello.php'], StrictMode::keepActive(['hello.php'], ['hello.php']), 'other plugins are free');
        $links = StrictMode::links(['deactivate' => 'x', 'delete' => 'y', 'settings' => 'z'], $own[0]);
        $this->assertArrayNotHasKey('deactivate', $links);
        $this->assertArrayHasKey('draco_strict', $links);

        wp_set_current_user(0);
        $this->assertSame(['hello.php'], StrictMode::keepActive(['hello.php'], $old), 'not a person in the dashboard: untouched');

        wp_set_current_user($a->ID);
        $this->upload($a);
        StrictMode::act('check', $a);
        $this->assertSame(['hello.php'], StrictMode::keepActive(['hello.php'], $old), 'unlocked: it can be switched off');
    }
}
