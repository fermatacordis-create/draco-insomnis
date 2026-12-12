<?php
declare(strict_types=1);

namespace Tests\Integration;

use DracoInsomnis\Login\AppFactor;
use DracoInsomnis\Login\AppScreen;
use DracoInsomnis\Login\Totp;

/** Users → Login app (docs/adr/0003): set-up, codes that work once, the screen and the profile. */
final class LoginAppTest extends TestCase
{
    private function code(string $secret, int $offset = 0): string
    {
        return Totp::code((string) Totp::base32Decode($secret), time() + $offset);
    }

    /** @return array{0: \WP_User, 1: string, 2: list<string>} the person, the secret and the backup codes */
    private function switchedOn(): array
    {
        update_option('draco_mfa_enabled', 'yes');
        $admin = $this->user('administrator');
        $secret = AppFactor::begin($admin->ID);
        $codes = [];
        // The code of the step before, so a test can still use the current one at login.
        $this->assertSame('on', AppFactor::confirm($admin->ID, $this->code($secret, -30), $codes));

        return [$admin, $secret, $codes];
    }

    private function screen(\WP_User $user): string
    {
        wp_set_current_user($user->ID);
        $_GET['page'] = AppScreen::SLUG;
        ob_start();
        AppScreen::render();
        $html = (string) ob_get_clean();
        $this->assertSame(substr_count($html, '<form'), substr_count($html, '</form>'));
        preg_match_all('/ id="([^"]+)"/', $html, $m);
        $ids = array_diff($m[1], ['_wpnonce']);
        $this->assertSame($ids, array_unique($ids), 'no repeated id');

        return $html;
    }

    private function proof(\WP_User $user, string $do, string $typed): string
    {
        $_POST['proof'] = $typed;
        $m = new \ReflectionMethod(AppScreen::class, 'withProof');
        $m->setAccessible(true);

        return (string) $m->invoke(null, $user, $do);
    }

    public function test_switching_on_keeps_the_secret_encrypted_and_makes_ten_backup_codes(): void
    {
        [$admin, $secret, $codes] = $this->switchedOn();
        $this->assertTrue(AppFactor::enabled($admin->ID));
        $this->assertSame($secret, AppFactor::secret($admin->ID));
        $stored = (string) get_user_meta($admin->ID, AppFactor::META_SECRET, true);
        $this->assertStringStartsWith('g1:', $stored);
        $this->assertStringNotContainsString($secret, $stored);
        $this->assertCount(10, $codes);
        $this->assertSame(10, AppFactor::remaining($admin->ID));
        $hashes = (array) get_user_meta($admin->ID, AppFactor::META_CODES, true);
        foreach ($codes as $c) {
            $this->assertNotContains($c, $hashes, 'codes are kept only as hashes');
        }
        $this->assertSame('', AppFactor::pendingSecret($admin->ID), 'the set-up is over');
        $this->assertSame($codes, AppFactor::takeShown($admin->ID), 'shown once…');
        $this->assertSame([], AppFactor::takeShown($admin->ID), '…and only once');
    }

    public function test_the_set_up_needs_a_right_code_in_time_and_few_tries(): void
    {
        $admin = $this->user('administrator');
        $codes = [];
        $this->assertSame('expired', AppFactor::confirm($admin->ID, '123456', $codes), 'nothing begun');
        $secret = AppFactor::begin($admin->ID);
        $wrong = $this->code($secret) === '000000' ? '111111' : '000000';
        for ($i = 0; $i < AppFactor::MAX_TRIES; $i++) {
            $this->assertSame('bad', AppFactor::confirm($admin->ID, $wrong, $codes));
        }
        $this->assertSame('limit', AppFactor::confirm($admin->ID, $this->code($secret), $codes), 'not even the right one after five wrong');
        $this->assertFalse(AppFactor::enabled($admin->ID));
        $this->assertSame([], $codes);

        $other = $this->user('administrator');
        $secret = AppFactor::begin($other->ID);
        $pending = get_user_meta($other->ID, AppFactor::META_PENDING, true);
        $pending['at'] = time() - AppFactor::PENDING_TTL - 1;
        update_user_meta($other->ID, AppFactor::META_PENDING, $pending);
        $this->assertSame('expired', AppFactor::confirm($other->ID, $this->code($secret), $codes));
    }

    public function test_an_app_code_works_once_and_older_steps_never(): void
    {
        [$admin, $secret] = $this->switchedOn();
        $code = $this->code($secret);
        $this->assertTrue(AppFactor::checkApp($admin->ID, $code));
        $this->assertFalse(AppFactor::checkApp($admin->ID, $code), 'the same code again');
        $this->assertFalse(AppFactor::checkApp($admin->ID, $this->code($secret, -30)), 'an older step');
        $this->assertSame('app', AppFactor::check($admin->ID, $this->code($secret, 30)), 'the next step, for a phone a little ahead');
    }

    public function test_a_backup_code_works_once(): void
    {
        [$admin, , $codes] = $this->switchedOn();
        $this->assertSame('backup', AppFactor::check($admin->ID, strtolower($codes[4])));
        $this->assertSame('', AppFactor::check($admin->ID, $codes[4]), 'spent');
        $this->assertSame(9, AppFactor::remaining($admin->ID));
        $this->assertSame('', AppFactor::check($admin->ID, 'ZZZZ-ZZZZ'));
        $this->assertFalse(AppFactor::useBackup($this->user('administrator')->ID, $codes[5]), 'codes belong to one person');
    }

    public function test_changed_salts_turn_the_app_off_instead_of_locking_the_person_out(): void
    {
        [$admin] = $this->switchedOn();
        update_user_meta($admin->ID, AppFactor::META_SECRET, 'g1:' . base64_encode(random_bytes(48)));
        $this->assertFalse(AppFactor::enabled($admin->ID));
        $this->assertTrue(AppFactor::unreadable($admin->ID));
        $this->assertStringContainsString('has to be set up again', $this->screen($admin));
    }

    public function test_the_screen_off_set_up_and_on(): void
    {
        update_option('draco_mfa_enabled', 'yes');
        $admin = $this->user('administrator');
        $html = $this->screen($admin);
        $this->assertStringContainsString('id="draco-app-begin"', $html);
        $this->assertStringNotContainsString('draco-app-qr', $html);

        $secret = AppFactor::begin($admin->ID);
        $html = $this->screen($admin);
        $this->assertStringContainsString('data-uri="otpauth://totp/', $html);
        $this->assertStringContainsString(esc_html(Totp::grouped($secret)), $html, 'the key to type by hand');
        $this->assertStringContainsString('id="draco-app-confirm"', $html);

        $codes = [];
        AppFactor::confirm($admin->ID, $this->code($secret), $codes);
        $html = $this->screen($admin);
        foreach ($codes as $c) {
            $this->assertStringContainsString('<code>' . $c . '</code>', $html);
        }
        $this->assertStringContainsString('Backup codes left: 10 of 10.', $html);
        $this->assertStringContainsString('id="draco-app-off"', $html);
        $html = $this->screen($admin);
        $this->assertStringNotContainsString('<code>' . $codes[0] . '</code>', $html, 'never shown again');
        $this->assertStringContainsString('dashicons-smartphone" aria-hidden="true"></span>Login app <span class="draco-nav__dot is-on"', $html, 'the tab says it is on');
    }

    public function test_nothing_to_set_up_without_the_two_step_login(): void
    {
        update_option('draco_mfa_enabled', 'yes');
        update_option('draco_mfa_optional', 'no'); // the offer to everyone is on by default
        $html = $this->screen($this->user('subscriber'));
        $this->assertStringContainsString('nothing to set up here', $html);
        $this->assertStringNotContainsString('draco-app-begin', $html);
    }

    public function test_new_codes_and_switching_off_need_a_code(): void
    {
        [$admin, $secret, $codes] = $this->switchedOn();
        AppFactor::takeShown($admin->ID);
        $this->mails = [];
        $this->assertSame('bad', $this->proof($admin, 'codes', 'ABCD-EFGH'));
        $this->assertSame('codes', $this->proof($admin, 'codes', $codes[0]));
        $fresh = AppFactor::takeShown($admin->ID);
        $this->assertCount(10, $fresh);
        $this->assertSame('', AppFactor::check($admin->ID, $codes[1]), 'the old codes no longer work');
        $this->assertCount(1, $this->mailsTo((string) $admin->user_email), 'the person is told');
        $this->assertSame('off', $this->proof($admin, 'off', $this->code($secret)));
        $this->assertFalse(AppFactor::enabled($admin->ID));
        $this->assertSame(0, AppFactor::remaining($admin->ID));
        $this->assertCount(2, $this->mailsTo((string) $admin->user_email));
    }

    public function test_an_administrator_sees_the_lost_phone_button_on_someone_elses_profile(): void
    {
        [$person] = $this->switchedOn();
        $admin = $this->user('administrator');
        wp_set_current_user($admin->ID);
        ob_start();
        AppScreen::profileSection($person);
        $html = (string) ob_get_clean();
        $this->assertStringContainsString('Uses a login app. Backup codes left: 10.', $html);
        $this->assertStringContainsString('action=draco_login_app_reset', $html);
        $this->assertStringContainsString('_wpnonce=', $html);
        wp_set_current_user($person->ID);
        ob_start();
        AppScreen::profileSection($person);
        $this->assertSame('', (string) ob_get_clean(), 'not on your own profile: use the screen, with a code');
    }
}
