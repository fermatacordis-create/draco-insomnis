<?php
declare(strict_types=1);

namespace Tests\Integration;

use DracoInsomnis\Core\WebAuthn;
use DracoInsomnis\Login\AccountLock;
use DracoInsomnis\Login\Challenge;
use DracoInsomnis\Login\Mfa;
use DracoInsomnis\Login\PasskeyLogin;
use DracoInsomnis\Login\Passkeys;
use Tests\Unit\FakeAuthenticator;

require_once __DIR__ . '/../unit/FakeAuthenticator.php';

/** Passkeys in WordPress (docs/adr/0009): storage, the second step and logging in without a password. */
final class PasskeysTest extends TestCase
{
    private function rp(): string
    {
        return (string) wp_parse_url(home_url(), PHP_URL_HOST);
    }

    private function origin(): string
    {
        return WebAuthn::originOf(home_url());
    }

    /** A person with one passkey, added as Users → Passkeys would. */
    private function withPasskey(string $role = 'administrator', int $flags = 0x05): array
    {
        update_option('draco_mfa_enabled', 'yes');
        $user = $this->user($role);
        $a = new FakeAuthenticator();
        $ch = WebAuthn::challenge();
        [$client, $att] = $a->create($ch, $this->origin(), $this->rp(), $flags);
        $reg = Passkeys::webauthn()->register($client, $att, $ch);
        $this->assertSame('ok', $reg['result']);
        $this->assertSame('ok', Passkeys::add($user->ID, $reg, 'Test key'));
        $a->handle = Passkeys::handle($user->ID);

        return [$user, $a];
    }

    /** What the page's script posts after navigator.credentials.get(). */
    private function post(FakeAuthenticator $a, string $challenge, int $flags = 0x05, ?string $handle = null): void
    {
        [$client, $auth, $sig] = $a->get($challenge, $this->origin(), $this->rp(), $flags);
        $_POST['pk_id'] = $a->idB64();
        $_POST['pk_client'] = WebAuthn::b64u($client);
        $_POST['pk_auth'] = WebAuthn::b64u($auth);
        $_POST['pk_sig'] = WebAuthn::b64u($sig);
        $_POST['pk_handle'] = $handle ?? (string) $a->handle;
    }

    public function test_storage_handle_limits_and_names(): void
    {
        [$user, $a] = $this->withPasskey();
        $this->assertCount(1, Passkeys::all($user->ID));
        $this->assertSame('Test key', Passkeys::all($user->ID)[0]['name']);
        $this->assertSame($user->ID, Passkeys::userByHandle(Passkeys::handle($user->ID)));
        $this->assertNotSame((string) $user->ID, Passkeys::handle($user->ID), 'the handle is not the account number');
        $this->assertSame(0, Passkeys::userByHandle('nope'));
        $reg = ['id' => $a->idB64(), 'key' => $a->registered(), 'alg' => -7, 'count' => 0, 'uv' => true, 'be' => false, 'bs' => false, 'aaguid' => ''];
        $this->assertSame('duplicate', Passkeys::add($user->ID, $reg, 'again'));
        $other = $this->user('administrator');
        $this->assertSame('duplicate', Passkeys::add($other->ID, $reg, 'someone else\'s'), 'one passkey, one account');
        for ($i = 1; $i < Passkeys::MAX; $i++) {
            $this->assertSame('ok', Passkeys::add($user->ID, ['id' => WebAuthn::b64u(random_bytes(16))] + $reg, ''));
        }
        $this->assertSame('full', Passkeys::add($user->ID, ['id' => WebAuthn::b64u(random_bytes(16))] + $reg, ''));
        $this->assertSame('Passkey 2', Passkeys::all($user->ID)[1]['name'], 'a name when none was given');
        $this->assertTrue(Passkeys::rename($user->ID, $a->idB64(), '  <b>My   phone</b> '));
        $this->assertSame('My phone', Passkeys::find($user->ID, $a->idB64())['name']);
        $this->assertTrue(Passkeys::remove($user->ID, $a->idB64()));
        $this->assertNull(Passkeys::find($user->ID, $a->idB64()));
    }

    public function test_enter_in_the_name_adds_nothing_and_says_why(): void
    {
        update_option('draco_mfa_enabled', 'yes');
        $user = $this->user('administrator');
        wp_set_current_user($user->ID);
        $challenge = Passkeys::newChallenge('reg_' . $user->ID);
        $_POST = ['do' => 'add', 'name' => 'my phone']; // what Enter sends: the name, no passkey
        $add = new \ReflectionMethod(\DracoInsomnis\Login\PasskeyScreen::class, 'add');
        $add->setAccessible(true);
        $this->assertSame('nokey', $add->invoke(null, $user));
        $this->assertSame([], Passkeys::all($user->ID));
        $this->assertSame($challenge, Passkeys::takeChallenge('reg_' . $user->ID), 'the button still works after it');
        $script = new \ReflectionMethod(\DracoInsomnis\Login\PasskeyScreen::class, 'enterScript');
        $script->setAccessible(true);
        $js = (string) $script->invoke(null);
        $this->assertStringStartsWith(';(function(){', $js, 'safe after the passkeys script');
        $this->assertStringContainsString('preventDefault', $js);
    }

    public function test_challenges_are_used_once(): void
    {
        $c = Passkeys::newChallenge('x');
        $this->assertSame($c, Passkeys::takeChallenge('x'));
        $this->assertSame('', Passkeys::takeChallenge('x'));
    }

    public function test_second_step_with_the_passkey(): void
    {
        [$user, $a] = $this->withPasskey();
        $row = Challenge::create($user->ID, Challenge::newCode(), '', 'passkey');
        $this->assertSame('passkey', Challenge::get($row['id'])['factor']);
        $this->post($a, Passkeys::newChallenge('mfa_' . $row['id']));
        $this->assertSame('ok', Mfa::checkPasskey($row));
        $this->assertNull(Challenge::get($row['id']), 'the challenge is over');
        $this->assertGreaterThan(0, Passkeys::find($user->ID, $a->idB64())['used']);
    }

    public function test_second_step_refuses_and_counts(): void
    {
        [$user, $a] = $this->withPasskey();
        $row = Challenge::create($user->ID, Challenge::newCode(), '', 'passkey');
        $this->post($a, WebAuthn::challenge());
        $this->assertSame('passkey_failed', Mfa::checkPasskey($row), 'no challenge kept for this login');
        $this->post($a, Passkeys::newChallenge('mfa_' . $row['id']));
        $_POST['pk_sig'] = WebAuthn::b64u(str_repeat("\x30", 70));
        $this->assertSame('passkey_failed', Mfa::checkPasskey($row), 'a broken signature');
        $other = new FakeAuthenticator();
        $this->post($other, Passkeys::newChallenge('mfa_' . $row['id']));
        $this->assertSame('passkey_failed', Mfa::checkPasskey($row), 'a passkey of nobody here');
        for ($i = 3; $i < Challenge::MAX_ATTEMPTS; $i++) {
            Mfa::checkPasskey($row);
        }
        $this->assertSame('locked', Mfa::checkPasskey($row));
    }

    public function test_a_copied_key_is_refused_and_the_person_told(): void
    {
        [$user, $a] = $this->withPasskey();
        $a->count = 9;
        $list = Passkeys::all($user->ID);
        $list[0]['count'] = 20;
        update_user_meta($user->ID, Passkeys::META, $list);
        $this->mails = [];
        $row = Challenge::create($user->ID, Challenge::newCode(), '', 'passkey');
        $this->post($a, Passkeys::newChallenge('mfa_' . $row['id']));
        $this->assertSame('passkey_failed', Mfa::checkPasskey($row));
        $this->assertStringContainsString('counter went back', $this->mailsTo((string) $user->user_email)[0]['message'] ?? '');
    }

    private function passwordless(FakeAuthenticator $a, ?string $handle = null)
    {
        $cid = str_repeat('ab', 16);
        $_COOKIE['draco_pkl'] = $cid;
        $_POST['draco_pk_login'] = wp_create_nonce('draco_pk_login');
        $this->post($a, Passkeys::newChallenge('login_' . $cid), 0x05, $handle);

        return PasskeyLogin::authenticate(null, '', '');
    }

    public function test_log_in_without_a_password(): void
    {
        [$user, $a] = $this->withPasskey();
        $got = $this->passwordless($a);
        $this->assertInstanceOf(\WP_User::class, $got);
        $this->assertSame($user->ID, $got->ID);
        $again = PasskeyLogin::authenticate(null, '', '');
        $this->assertInstanceOf(\WP_Error::class, $again, 'the same challenge cannot be used twice');
    }

    public function test_log_in_without_a_password_needs_the_person_checked(): void
    {
        [, $a] = $this->withPasskey();
        $cid = str_repeat('cd', 16);
        $_COOKIE['draco_pkl'] = $cid;
        $_POST['draco_pk_login'] = wp_create_nonce('draco_pk_login');
        $this->post($a, Passkeys::newChallenge('login_' . $cid), 0x01);
        $this->assertInstanceOf(\WP_Error::class, PasskeyLogin::authenticate(null, '', ''), 'present but not verified');
    }

    public function test_log_in_without_a_password_refusals(): void
    {
        [$user, $a] = $this->withPasskey();
        $other = $this->user('administrator');
        // Someone who could co-sign (ADR 0022, step 2: a passkey or the login app), so the co-signature applies below.
        $this->giveApp($other);
        $this->assertInstanceOf(\WP_Error::class, $this->passwordless($a, Passkeys::handle($other->ID)), 'someone else\'s handle');
        $_POST['draco_pk_login'] = 'bad';
        $this->assertInstanceOf(\WP_Error::class, PasskeyLogin::authenticate(null, '', ''), 'a bad nonce');

        update_option('draco_cosign_enabled', 'yes');
        remove_filter('authenticate', [\DracoInsomnis\Login\CoSign::class, 'atAuthenticate'], \DracoInsomnis\Login\CoSign::PRIORITY);
        $got = $this->passwordless($a);
        $this->assertInstanceOf(\WP_Error::class, $got, 'the co-signature is on but its step is not there (CoSignMemoryTest has the rest)');
        update_option('draco_cosign_enabled', 'no');

        update_option(AccountLock::OPTION_ENABLED, 'yes');
        $got = $this->passwordless($a);
        $this->assertInstanceOf(\WP_Error::class, $got, 'an account the lock refuses');
        $this->assertSame('draco_lock', $got->get_error_code());
        update_option(AccountLock::OPTION_ENABLED, 'no');

        unset($_POST['pk_id']);
        $this->assertNull(PasskeyLogin::authenticate(null, '', ''), 'without a passkey the login goes on as usual');
        $this->assertSame($user, PasskeyLogin::authenticate($user, 'x', 'y'));
    }
}
