<?php
declare(strict_types=1);

namespace Tests\Integration;

use DracoInsomnis\Core\WebAuthn;
use DracoInsomnis\Login\Challenge;
use DracoInsomnis\Login\Passkeys;
use DracoInsomnis\Login\StepUp;
use Tests\Unit\FakeAuthenticator;

require_once __DIR__ . '/../unit/FakeAuthenticator.php';

/** A passkey before changing code (docs/adr/0017, phase 1). */
final class StepUpTest extends TestCase
{
    private function on(): \WP_User
    {
        update_option('draco_mfa_enabled', 'yes');
        $a = $this->user('administrator');
        wp_set_current_user($a->ID);

        return $a;
    }

    private function withPasskey(\WP_User $user): FakeAuthenticator
    {
        $a = new FakeAuthenticator();
        $ch = WebAuthn::challenge();
        $rp = (string) wp_parse_url(home_url(), PHP_URL_HOST);
        [$client, $att] = $a->create($ch, WebAuthn::originOf(home_url()), $rp, 0x05);
        $reg = Passkeys::webauthn()->register($client, $att, $ch);
        $this->assertSame('ok', Passkeys::add($user->ID, $reg, 'Test key'));
        $a->handle = Passkeys::handle($user->ID);

        return $a;
    }

    public function test_on_only_with_the_two_step_login(): void
    {
        $this->assertFalse(StepUp::active(), 'the two-step login is off');
        update_option('draco_mfa_enabled', 'yes');
        $this->assertTrue(StepUp::active(), 'on by default');
        update_option(StepUp::OPTION, 'no');
        $this->assertFalse(StepUp::active());
        $this->assertSame(10, StepUp::minutes());
        update_option(StepUp::OPTION_MINUTES, '99');
        $this->assertSame(10, StepUp::minutes(), 'out of 5–15: the default');
    }

    public function test_what_is_asked(): void
    {
        $this->on();
        foreach ([
            ['update.php', 'GET', ['action' => 'install-plugin'], 'code'],
            ['update.php', 'POST', ['action' => 'upload-plugin'], 'code'],
            ['update.php', 'GET', ['action' => 'upgrade-theme'], 'code'],
            ['update-core.php', 'POST', ['action' => 'do-plugin-upgrade'], 'code'],
            ['plugin-install.php', 'GET', [], 'code'],
            ['theme-editor.php', 'GET', [], 'code'],
            ['plugins.php', 'GET', ['action' => 'activate'], 'code'],
            ['plugins.php', 'POST', ['action' => '-1', 'action2' => 'activate-selected'], 'code'],
            ['themes.php', 'GET', ['action' => 'activate'], 'code'],
            ['plugins.php', 'GET', ['action' => 'delete-selected', 'checked' => ['hello.php']], 'code'],
            ['plugins.php', 'POST', ['action' => '-1', 'action2' => 'delete-selected'], 'code'],
            ['plugins.php', 'POST', ['action' => 'delete-selected', 'verify-delete' => '1'], 'code'],
            ['themes.php', 'GET', ['action' => 'delete', 'stylesheet' => 'twentytwenty'], 'code'],
            ['themes.php', 'POST', ['action' => 'delete-selected'], 'code'],
            ['admin-ajax.php', 'POST', ['action' => 'delete-plugin'], 'code'],
            ['admin-ajax.php', 'POST', ['action' => 'delete-theme'], 'code'],
            ['admin-ajax.php', 'POST', ['action' => 'update-plugin'], 'code'],
            ['admin-ajax.php', 'POST', ['action' => 'edit-theme-plugin-file'], 'code'],
            ['user-new.php', 'POST', ['action' => 'createuser', 'role' => 'administrator'], 'role'],
            ['user-new.php', 'POST', ['action' => 'createuser', 'role' => 'editor'], 'role'],
            ['users.php', 'GET', ['changeit' => 'Change', 'new_role' => 'administrator'], 'role'],
            ['users.php', 'GET', ['changeit2' => 'Change', 'new_role2' => 'editor'], 'role'],
        ] as [$page, $method, $req, $want]) {
            $this->assertSame($want, StepUp::classify($page, $method, $req), "$page " . json_encode($req));
        }
        foreach ([
            ['plugins.php', 'GET', []],
            ['plugins.php', 'GET', ['action' => 'deactivate']],
            ['themes.php', 'GET', []],
            ['update-core.php', 'GET', []],
            ['update-core.php', 'POST', ['action' => 'do-translation-upgrade']],
            ['user-new.php', 'GET', []],
            ['user-new.php', 'POST', ['action' => 'createuser', 'role' => 'subscriber']],
            ['users.php', 'GET', ['changeit' => 'Change', 'new_role' => 'subscriber']],
            ['admin-ajax.php', 'POST', ['action' => 'heartbeat']],
            ['options-general.php', 'POST', ['action' => 'update']],
        ] as [$page, $method, $req]) {
            $this->assertSame('', StepUp::classify($page, $method, $req), "$page " . json_encode($req));
        }
    }

    public function test_promoting_someone_already_with_that_role_is_not_asked(): void
    {
        $this->on();
        $ed = $this->user('editor');
        $this->assertSame('', StepUp::classify('user-edit.php', 'POST', ['action' => 'update', 'user_id' => $ed->ID, 'role' => 'editor']));
        $this->assertSame('role', StepUp::classify('user-edit.php', 'POST', ['action' => 'update', 'user_id' => $ed->ID, 'role' => 'administrator']));
        $this->assertSame('', StepUp::classify('user-edit.php', 'POST', ['action' => 'update', 'user_id' => $ed->ID]), 'the profile without a role field');
    }

    public function test_confirm_with_the_passkey_opens_for_this_session(): void
    {
        $user = $this->on();
        $a = $this->withPasskey($user);
        $this->assertFalse(StepUp::open());
        $this->assertFalse(StepUp::mayUseEmail($user), 'with a passkey, no e-mail code');
        [$client, $auth, $sig] = $a->get(Passkeys::newChallenge('stepup_' . $user->ID), WebAuthn::originOf(home_url()), (string) wp_parse_url(home_url(), PHP_URL_HOST), 0x05);
        $_POST = ['pk_id' => $a->idB64(), 'pk_client' => WebAuthn::b64u($client), 'pk_auth' => WebAuthn::b64u($auth), 'pk_sig' => WebAuthn::b64u($sig), 'pk_handle' => ''];
        $this->assertSame('ok', StepUp::act('passkey', $user));
        $this->assertTrue(StepUp::open());
        $this->assertSame('failed', StepUp::act('passkey', $user), 'the challenge works once');

        $other = $this->user('administrator');
        wp_set_current_user($other->ID);
        $this->assertFalse(StepUp::open(), 'only the person who confirmed');
        wp_set_current_user($user->ID);
        update_user_meta($user->ID, StepUp::META_OPEN, ['until' => time() - 1, 'session' => 'x']);
        $this->assertFalse(StepUp::open(), 'over after the minutes');
    }

    public function test_someone_else_s_passkey_does_not_confirm(): void
    {
        $user = $this->on();
        $this->withPasskey($user);
        $other = $this->user('administrator');
        $theirs = $this->withPasskey($other);
        [$client, $auth, $sig] = $theirs->get(Passkeys::newChallenge('stepup_' . $user->ID), WebAuthn::originOf(home_url()), (string) wp_parse_url(home_url(), PHP_URL_HOST), 0x05);
        $_POST = ['pk_id' => $theirs->idB64(), 'pk_client' => WebAuthn::b64u($client), 'pk_auth' => WebAuthn::b64u($auth), 'pk_sig' => WebAuthn::b64u($sig), 'pk_handle' => ''];
        $this->assertSame('failed', StepUp::act('passkey', $user));
        $this->assertFalse(StepUp::open());
    }

    public function test_the_code_by_e_mail_for_someone_without_a_passkey(): void
    {
        $user = $this->on();
        $this->assertTrue(StepUp::mayUseEmail($user));
        $this->mails = [];
        $this->assertSame('sent', StepUp::act('send', $user));
        $mail = $this->mailsTo((string) $user->user_email)[0]['message'] ?? '';
        $this->assertSame(1, preg_match('/>(\d{6})</', $mail, $m), 'the code in the mail');
        $_POST = ['code' => '000000' === $m[1] ? '111111' : '000000'];
        $this->assertSame('wrong', StepUp::act('email', $user));
        $_POST = ['code' => $m[1]];
        $this->assertSame('ok', StepUp::act('email', $user));
        $this->assertTrue(StepUp::open());
        $this->assertSame('expired', StepUp::act('email', $user), 'used once');
    }

    public function test_no_e_mail_code_when_the_site_says_not_allowed(): void
    {
        $user = $this->on();
        update_option(StepUp::OPTION_NOPASSKEY, 'deny');
        $this->assertFalse(StepUp::mayUseEmail($user));
        $this->assertSame('denied', StepUp::act('send', $user));
        $this->assertFalse(StepUp::open());
    }

    public function test_e_mail_code_tries(): void
    {
        $user = $this->on();
        update_user_meta($user->ID, StepUp::META_CODE, ['hash' => Challenge::hash('123456'), 'at' => time(), 'tries' => 0]);
        $_POST = ['code' => '654321'];
        for ($i = 1; $i < StepUp::MAX_TRIES; $i++) {
            $this->assertSame('wrong', StepUp::act('email', $user));
        }
        $this->assertSame('tries', StepUp::act('email', $user));
        $_POST = ['code' => '123456'];
        $this->assertSame('expired', StepUp::act('email', $user), 'the code is gone after too many tries');
    }

    public function test_rest_plugin_routes_need_the_confirmation(): void
    {
        $this->on();
        $req = new \WP_REST_Request('POST', '/wp/v2/plugins');
        $got = StepUp::rest(null, null, $req);
        $this->assertInstanceOf(\WP_Error::class, $got);
        $this->assertSame('draco_confirm', $got->get_error_code());
        $this->assertNull(StepUp::rest(null, null, new \WP_REST_Request('GET', '/wp/v2/plugins')), 'reading is free');
        $this->assertNull(StepUp::rest(null, null, new \WP_REST_Request('POST', '/wp/v2/posts')));
        $user = new \WP_REST_Request('POST', '/wp/v2/users');
        $user->set_param('roles', ['administrator']);
        $this->assertInstanceOf(\WP_Error::class, StepUp::rest(null, null, $user));
        update_user_meta(get_current_user_id(), StepUp::META_OPEN, ['until' => time() + 600, 'session' => hash_hmac('sha256', 'stepup|', wp_salt('auth'))]);
        $this->assertTrue(StepUp::open());
        $this->assertNull(StepUp::rest(null, null, $req), 'confirmed: it goes on');
    }

    public function test_nobody_logged_in_is_not_asked(): void
    {
        update_option('draco_mfa_enabled', 'yes');
        wp_set_current_user(0);
        $this->assertFalse(StepUp::human());
        $this->assertNull(StepUp::rest(null, null, new \WP_REST_Request('POST', '/wp/v2/plugins')), 'cron, CLI and visitors: untouched');
    }

    public function test_back_stays_in_the_dashboard(): void
    {
        // As PHP gives it: already decoded once.
        $_GET['back'] = admin_url('update.php?action=install-plugin&plugin=hello-dolly&_wpnonce=abc');
        $this->assertSame(admin_url('update.php?action=install-plugin&plugin=hello-dolly&_wpnonce=abc'), StepUp::back(), 'with its own query');
        $this->assertStringContainsString('back=' . rawurlencode($_GET['back']), StepUp::confirmUrl($_GET['back']), 'encoded once in the link');
        $_GET['back'] = 'https://evil.example/x';
        $this->assertSame(admin_url(), StepUp::back());
        $_GET['back'] = home_url('/');
        $this->assertSame(admin_url(), StepUp::back(), 'not the public site either');
    }

    public function test_a_link_comes_back_whole(): void
    {
        $path = (string) wp_parse_url(admin_url('plugins.php'), PHP_URL_PATH);
        $_SERVER['REQUEST_URI'] = $path . '?action=activate&plugin=hello-dolly%2Fhello.php&_wpnonce=abc';
        $m = new \ReflectionMethod(StepUp::class, 'currentUrl');
        $m->setAccessible(true);
        $url = (string) $m->invoke(null);
        $this->assertSame(admin_url('plugins.php') . '?action=activate&plugin=hello-dolly%2Fhello.php&_wpnonce=abc', $url, 'the %2F of folder/file stays');
        $_GET['back'] = (string) (wp_parse_args((string) wp_parse_url(StepUp::confirmUrl($url), PHP_URL_QUERY))['back'] ?? ''); // decoded once, as PHP does
        $this->assertSame($url, StepUp::back(), 'there and back');
    }

    public function test_a_form_posted_from_a_path_comes_back_to_it(): void
    {
        // Forms post their page in _wp_http_referer as a path, not a full address.
        $m = new \ReflectionMethod(StepUp::class, 'absolute');
        $m->setAccessible(true);
        $path = (string) wp_parse_url(admin_url('user-new.php'), PHP_URL_PATH);
        $this->assertSame(admin_url('user-new.php'), (string) $m->invoke(null, $path));
        $this->assertSame(admin_url('user-new.php'), (string) $m->invoke(null, admin_url('user-new.php')), 'a full address stays');
        $this->assertSame(admin_url(), (string) $m->invoke(null, ''), 'nothing → the dashboard');
        $_GET['back'] = (string) $m->invoke(null, '//evil.example/wp-admin/');
        $this->assertSame(admin_url(), StepUp::back(), 'another site is still refused');
    }
}
