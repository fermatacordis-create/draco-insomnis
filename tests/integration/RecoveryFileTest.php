<?php
declare(strict_types=1);

namespace Tests\Integration;

use DracoInsomnis\Login\AccountLock;
use DracoInsomnis\Login\PasskeyScreen;
use DracoInsomnis\Login\RecoveryFile;
use DracoInsomnis\Login\RecoveryFileCheck;

/** Getting back in by uploading a file to the server (docs/adr/0018). */
final class RecoveryFileTest extends TestCase
{
    /** @var list<string> */
    private array $files = [];

    protected function tearDown(): void
    {
        foreach ($this->files as $f) {
            if (is_file($f) || is_link($f)) {
                unlink($f);
            }
        }
        parent::tearDown();
    }

    /** Uploads the file a request asked for, to $folder (default: the folder of wp-config.php). */
    private function upload(array $row, string $code, string $folder = ''): string
    {
        $path = rtrim($folder !== '' ? $folder : RecoveryFile::folder(), '/') . '/' . RecoveryFileCheck::fileName((string) $row['fid']);
        file_put_contents($path, RecoveryFileCheck::content($code));
        $this->files[] = $path;

        return $path;
    }

    public function test_on_by_default_and_the_folder_is_the_one_of_wp_config(): void
    {
        $this->assertTrue(RecoveryFile::enabled());
        $this->assertFileExists(RecoveryFile::folder() . 'wp-config.php');
        update_option(RecoveryFile::OPTION, 'no');
        $this->assertFalse(RecoveryFile::enabled());
        $this->assertSame('', RecoveryFile::link());
    }

    public function test_an_administrator_gets_back_in_with_the_right_file(): void
    {
        $admin = $this->user('administrator');
        [$result, $rid, $row, $code] = RecoveryFile::ask($admin->user_login);
        $this->assertSame('ok', $result);
        $this->assertSame($admin->ID, $row['user_id']);
        $this->assertSame('missing', RecoveryFile::check($rid, $row), 'nothing uploaded yet');
        $this->upload($row, $code);
        $this->assertSame('ok', RecoveryFile::check($rid, $row));
    }

    public function test_by_e_mail_too(): void
    {
        $admin = $this->user('administrator');
        [, $rid, $row, $code] = RecoveryFile::ask($admin->user_email);
        $this->upload($row, $code);
        $this->assertSame('ok', RecoveryFile::check($rid, $row));
    }

    public function test_a_file_in_uploads_is_not_seen(): void
    {
        $admin = $this->user('administrator');
        [, $rid, $row, $code] = RecoveryFile::ask($admin->user_login);
        $this->upload($row, $code, wp_upload_dir()['basedir']);
        $this->assertSame('missing', RecoveryFile::check($rid, $row));
    }

    public function test_the_code_of_another_request_does_not_work(): void
    {
        $admin = $this->user('administrator');
        [, $rid, $row] = RecoveryFile::ask($admin->user_login);
        $this->upload($row, RecoveryFileCheck::newCode());
        $this->assertSame('wrong', RecoveryFile::check($rid, $row));
    }

    public function test_people_who_may_not_use_it_get_a_file_that_never_works(): void
    {
        foreach (['subscriber', 'nobody'] as $who) {
            $login = $who === 'nobody' ? 'nobody_' . bin2hex(random_bytes(3)) : $this->user($who)->user_login;
            [$result, $rid, $row, $code] = RecoveryFile::ask($login);
            $this->assertSame('ok', $result, 'the screen does not tell which accounts exist');
            $this->assertSame(0, $row['user_id']);
            $this->upload($row, $code);
            $this->assertSame('wrong', RecoveryFile::check($rid, $row), $who);
        }
    }

    public function test_with_the_lock_only_approved_accounts(): void
    {
        $owner = $this->user('administrator');
        $other = $this->user('administrator');
        AccountLock::enable($owner);
        AccountLock::revoke($other->ID);
        $this->assertTrue(RecoveryFile::eligible($owner));
        $this->assertFalse(RecoveryFile::eligible($other));
        [, , $row] = RecoveryFile::ask($other->user_login);
        $this->assertSame(0, $row['user_id']);
    }

    public function test_five_tries_then_over(): void
    {
        $admin = $this->user('administrator');
        [, $rid, $row] = RecoveryFile::ask($admin->user_login);
        for ($i = 1; $i < RecoveryFile::MAX_TRIES; $i++) {
            $this->assertSame('missing', RecoveryFile::check($rid, (array) get_transient('draco_rfile_' . $rid)));
        }
        $this->assertSame('locked', RecoveryFile::check($rid, (array) get_transient('draco_rfile_' . $rid)));
        $this->assertFalse(get_transient('draco_rfile_' . $rid));
    }

    public function test_after_fifteen_minutes_it_is_over(): void
    {
        $admin = $this->user('administrator');
        [, $rid, $row, $code] = RecoveryFile::ask($admin->user_login);
        $this->upload($row, $code);
        $row['at'] = time() - RecoveryFileCheck::TTL - 1;
        $this->assertSame('expired', RecoveryFile::check($rid, $row));
    }

    public function test_three_requests_per_account_an_hour(): void
    {
        $admin = $this->user('administrator');
        for ($i = 0; $i < RecoveryFile::PER_USER_HOUR; $i++) {
            $this->assertSame('ok', RecoveryFile::ask($admin->user_login)[0]);
        }
        $this->assertSame('busy', RecoveryFile::ask($admin->user_login)[0]);
    }

    public function test_the_recovery_session_reaches_only_the_screens_to_get_a_way_in(): void
    {
        $this->assertTrue(RecoveryFile::allowed('users.php', PasskeyScreen::SLUG));
        $this->assertTrue(RecoveryFile::allowed('profile.php', ''), 'a new password');
        $this->assertTrue(RecoveryFile::allowed('admin-post.php', '', 'draco_passkeys'));
        $this->assertFalse(RecoveryFile::allowed('admin-post.php', '', 'draco_passkeys_reset'), 'not other people\'s passkeys');
        $this->assertFalse(RecoveryFile::allowed('admin-post.php', '', 'some_plugin_action'));
        $this->assertFalse(RecoveryFile::allowed('plugin-install.php', ''));
        $this->assertFalse(RecoveryFile::allowed('user-new.php', ''));
        $this->assertFalse(RecoveryFile::allowed('users.php', ''));

        $admin = $this->user('administrator');
        wp_set_current_user($admin->ID);
        $this->assertNull(RecoveryFile::noRest(null));
        update_user_meta($admin->ID, RecoveryFile::META_SESSION, ['until' => time() + 60, 'left' => '']);
        $this->assertInstanceOf(\WP_Error::class, RecoveryFile::noRest(null), 'no REST API in a recovery session');
        RecoveryFile::onLogout();
        $this->assertNull(RecoveryFile::session($admin->ID));
    }

    public function test_everyone_is_told(): void
    {
        $admin = $this->user('administrator', 'lost@example.org');
        $other = $this->user('administrator', 'other@example.org');
        $tell = new \ReflectionMethod(RecoveryFile::class, 'tell');
        $tell->setAccessible(true);
        $tell->invoke(null, $admin);
        $this->assertCount(1, $this->mailsTo('lost@example.org'));
        $this->assertCount(1, $this->mailsTo('other@example.org'));
        $this->assertStringContainsString('uploading a file', $this->mailsTo('other@example.org')[0]['subject']);
        unset($other);
    }
}
