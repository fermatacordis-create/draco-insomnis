<?php
declare(strict_types=1);

namespace Tests\Integration;

use DracoInsomnis\Login\AppFactor;
use DracoInsomnis\Login\Challenge;
use DracoInsomnis\Login\Mfa;
use DracoInsomnis\Login\Totp;

/** The code step with the login app (docs/adr/0003): app code, backup code, and their limits. */
final class LoginAppStepTest extends TestCase
{
    /** @return array{0: \WP_User, 1: string, 2: list<string>} */
    private function withApp(): array
    {
        update_option('draco_mfa_enabled', 'yes');
        $admin = $this->user('administrator');
        $secret = AppFactor::begin($admin->ID);
        $codes = [];
        $this->assertSame('on', AppFactor::confirm($admin->ID, Totp::code((string) Totp::base32Decode($secret), time() - 30), $codes));
        AppFactor::takeShown($admin->ID);

        return [$admin, $secret, $codes];
    }

    /** @return array{id: string, user_id: int, hash: string, expires_at: int, attempts: int, auth_id: string, factor: string} */
    private function appChallenge(\WP_User $user): array
    {
        $row = Challenge::create($user->ID, Challenge::newCode(), '', 'app');
        $this->assertSame('app', Challenge::get($row['id'])['factor'] ?? '');

        return $row;
    }

    public function test_an_e_mail_challenge_stays_an_e_mail_challenge(): void
    {
        $row = Challenge::create(7, '123456');
        $this->assertSame('email', Challenge::get($row['id'])['factor'] ?? '');
        $this->assertSame('ok', Challenge::check($row['id'], '123456'));
    }

    public function test_the_app_code_lets_the_person_in_once(): void
    {
        [$admin, $secret] = $this->withApp();
        $row = $this->appChallenge($admin);
        $_POST['code'] = Totp::code((string) Totp::base32Decode($secret), time());
        $this->assertSame('ok', Mfa::checkAppCode($row));
        $this->assertNull(Challenge::get($row['id']), 'the challenge is over');
        $again = $this->appChallenge($admin);
        $this->assertSame('wrong', Mfa::checkAppCode($again), 'the same code at the next login');
    }

    public function test_a_backup_code_lets_the_person_in_and_they_are_told(): void
    {
        [$admin, , $codes] = $this->withApp();
        $this->mails = [];
        $row = $this->appChallenge($admin);
        $_POST['backup'] = $codes[2];
        $this->assertSame('ok', Mfa::checkAppCode($row));
        $mails = $this->mailsTo((string) $admin->user_email);
        $this->assertCount(1, $mails);
        $this->assertStringContainsString('Backup codes left: 9.', $mails[0]['message']);
        $this->assertSame('wrong', Mfa::checkAppCode($this->appChallenge($admin)), 'spent');
    }

    public function test_five_wrong_codes_close_the_app_path_for_this_person_whatever_the_login(): void
    {
        [$admin, $secret] = $this->withApp();
        $right = Totp::code((string) Totp::base32Decode($secret), time());
        $_POST['code'] = $right === '000000' ? '111111' : '000000';
        for ($i = 0; $i < AppFactor::MAX_TRIES; $i++) {
            // A new login each time: the limit belongs to the person, not to one challenge.
            $this->assertSame('wrong', Mfa::checkAppCode($this->appChallenge($admin)));
        }
        $this->assertTrue(AppFactor::loginBlocked($admin->ID));
        $_POST['code'] = $right;
        $this->assertSame('app_locked', Mfa::checkAppCode($this->appChallenge($admin)), 'not even the right one');
    }

    public function test_one_login_allows_five_tries(): void
    {
        [$admin] = $this->withApp();
        $row = $this->appChallenge($admin);
        $_POST['backup'] = 'ZZZZ-ZZZZ';
        for ($i = 0; $i < Challenge::MAX_ATTEMPTS; $i++) {
            delete_transient('draco_app_fail_' . $admin->ID); // only this login's own count matters here
            $this->assertSame('wrong', Mfa::checkAppCode($row));
        }
        $this->assertSame('locked', Mfa::checkAppCode($row));
        $this->assertNull(Challenge::get($row['id']));
    }
}
