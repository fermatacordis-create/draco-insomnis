<?php
declare(strict_types=1);

namespace Tests\Integration;

use DracoInsomnis\Core\WebAuthn;
use DracoInsomnis\Login\PasskeyOnly;
use DracoInsomnis\Login\Passkeys;
use DracoInsomnis\Login\PasskeyScreen;
use DracoInsomnis\Login\StepUp;
use Tests\Unit\FakeAuthenticator;

require_once __DIR__ . '/../unit/FakeAuthenticator.php';

/** «Log in only with my passkey» (docs/adr/0009, 13-dic-2026): the person's choice, and its way back. */
final class PasskeyOnlyTest extends TestCase
{
    private function withPasskey(string $role = 'customer'): \WP_User
    {
        update_option('draco_mfa_enabled', 'yes');
        $user = $this->user($role === 'customer' && get_role('customer') === null ? 'subscriber' : $role);
        $a = new FakeAuthenticator();
        $ch = WebAuthn::challenge();
        [$client, $att] = $a->create($ch, WebAuthn::originOf(home_url()), (string) wp_parse_url(home_url(), PHP_URL_HOST), 0x05);
        $reg = Passkeys::webauthn()->register($client, $att, $ch);
        $this->assertSame('ok', Passkeys::add($user->ID, $reg, 'Phone'));

        return $user;
    }

    private function only(\WP_User $user, bool $on, array $post): string
    {
        $_POST = $post;
        $m = new \ReflectionMethod(PasskeyScreen::class, 'only');
        $m->setAccessible(true);

        return (string) $m->invoke(null, $user, $on);
    }

    public function test_off_until_the_person_chooses_it(): void
    {
        $user = $this->withPasskey();
        $this->assertTrue(PasskeyOnly::canChoose($user->ID));
        $this->assertFalse(PasskeyOnly::on($user->ID));
        $nobody = $this->user('subscriber');
        $this->assertFalse(PasskeyOnly::canChoose($nobody->ID), 'only with a passkey');
        PasskeyOnly::set($nobody->ID, true);
        $this->assertFalse(PasskeyOnly::on($nobody->ID), 'never without a passkey');
    }

    public function test_switching_it_on_needs_the_warning_read_and_the_password(): void
    {
        $user = $this->withPasskey();
        $this->assertSame('mustagree', $this->only($user, true, ['password' => 'Long-Pass-123!']));
        $this->assertSame('badpassword_only', $this->only($user, true, ['password' => 'wrong', 'understood' => '1']));
        $this->assertFalse(PasskeyOnly::on($user->ID));
        $this->assertSame('only_on', $this->only($user, true, ['password' => 'Long-Pass-123!', 'understood' => '1']));
        $this->assertTrue(PasskeyOnly::on($user->ID));
        $this->assertNotEmpty(array_filter($this->mails, static fn (array $m): bool => str_contains((string) $m['message'], 'opens only with a passkey')), 'the person is told');
        $this->assertSame('badpassword_only', $this->only($user, false, ['password' => 'wrong']));
        $this->assertSame('only_off', $this->only($user, false, ['password' => 'Long-Pass-123!']));
        $this->assertFalse(PasskeyOnly::on($user->ID));
    }

    public function test_the_confirmation_before_changing_code_takes_only_the_passkey(): void
    {
        $user = $this->withPasskey('administrator');
        update_option(StepUp::OPTION_NOPASSKEY, 'email');
        PasskeyOnly::set($user->ID, true);
        $this->assertFalse(StepUp::mayUseEmail($user));
        $this->assertSame('denied', StepUp::act('app', $user));
        $this->assertSame('denied', StepUp::act('send', $user));
    }

    public function test_without_passkeys_it_ends(): void
    {
        $user = $this->withPasskey();
        PasskeyOnly::set($user->ID, true);
        Passkeys::remove($user->ID, (string) Passkeys::all($user->ID)[0]['id']);
        $this->assertSame('', get_user_meta($user->ID, PasskeyOnly::META, true), 'the last passkey removed');

        $user = $this->withPasskey();
        PasskeyOnly::set($user->ID, true);
        Passkeys::removeAll($user->ID); // an administrator, for a lost phone
        $this->assertSame('', get_user_meta($user->ID, PasskeyOnly::META, true));
        $this->assertFalse(PasskeyOnly::on($user->ID));
    }

    public function test_a_site_can_refuse_it(): void
    {
        $user = $this->withPasskey();
        PasskeyOnly::set($user->ID, true);
        add_filter('draco_insomnis_passkey_only_allowed', '__return_false');
        try {
            $this->assertFalse(PasskeyOnly::on($user->ID));
            $this->assertFalse(PasskeyOnly::canChoose($user->ID));
        } finally {
            remove_filter('draco_insomnis_passkey_only_allowed', '__return_false');
        }
    }
}
