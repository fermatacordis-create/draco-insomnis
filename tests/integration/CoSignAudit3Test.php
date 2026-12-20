<?php

declare(strict_types=1);

namespace Tests\Integration;

use DracoInsomnis\Login\CoSign;
use DracoInsomnis\Login\CoSignMemory;
use DracoInsomnis\Login\Mfa;
use DracoInsomnis\Login\Passkeys;
use DracoInsomnis\Login\RecoveryFile;

/**
 * The third independent review of the co-signature (ADR 0022, step 4: findings W1–W8). Each test is
 * the reviewer's proof turned around: it fails if the weakness comes back. None of them may lock out
 * a legitimate administrator.
 */
final class CoSignAudit3Test extends TestCase
{
    private const PASS = 'Long-Pass-123!';
    private \WP_User $adminA;
    private \WP_User $adminB;

    protected function setUp(): void
    {
        parent::setUp();
        $this->adminA = $this->user('administrator', 'w3-a-' . bin2hex(random_bytes(2)) . '@example.org');
        $this->adminB = $this->user('administrator', 'w3-b-' . bin2hex(random_bytes(2)) . '@example.org');
        $this->giveApp($this->adminB);
        update_option(CoSign::OPTION_ENABLED, 'yes');
        update_option(Mfa::OPTION_ENABLED, 'no');
        wp_set_current_user(0);
        (new \ReflectionProperty(CoSign::class, 'grant'))->setValue(null, '');
        (new \ReflectionProperty(CoSign::class, 'checked'))->setValue(null, []);
        Mfa::boot();
        CoSign::boot();
        add_filter('wp_redirect', static function (string $to): string {
            throw new \RuntimeException('redirect:' . $to);
        });
    }

    protected function tearDown(): void
    {
        $_POST = [];
        $_COOKIE = [];
        $_SERVER['REQUEST_METHOD'] = 'GET';
        remove_all_filters('wp_redirect');
        (new \ReflectionProperty(CoSign::class, 'checked'))->setValue(null, []);
        parent::tearDown();
    }

    /** @param mixed ...$args */
    private function call(string $method, ...$args)
    {
        $m = new \ReflectionMethod(CoSign::class, $method);
        $m->setAccessible(true);

        return $m->invoke(null, ...$args);
    }

    private function login(string $user, string $pass): string
    {
        try {
            $r = wp_authenticate($user, $pass);

            return $r instanceof \WP_User ? 'in:' . $r->ID : 'err:' . $r->get_error_code();
        } catch (\RuntimeException $e) {
            return $e->getMessage();
        }
    }

    private function mfaOn(): void
    {
        update_option(Mfa::OPTION_ENABLED, 'yes');
        remove_filter('authenticate', [CoSign::class, 'closeGate'], PHP_INT_MAX);
        Mfa::boot();
        add_filter('authenticate', [CoSign::class, 'closeGate'], PHP_INT_MAX, 3);
    }

    private function resetThroughMailbox(\WP_User $who, string $newPassword): \WP_User
    {
        $this->mails = [];
        $this->assertTrue(retrieve_password($who->user_login) === true);
        $mail = $this->mailsTo($who->user_email);
        $this->assertNotEmpty($mail);
        $this->assertSame(1, preg_match('/key=([A-Za-z0-9]+)/', $mail[0]['message'], $km));
        $user = check_password_reset_key($km[1], $who->user_login);
        $this->assertInstanceOf(\WP_User::class, $user);
        reset_password($user, $newPassword);

        return get_userdata($who->ID);
    }

    private function verify(\WP_User $primary, string $login, string $pass, string $code): string
    {
        $tok = CoSign::createChallenge($primary);

        return (string) $this->call('verify', $tok, CoSign::getChallenge($tok), $login, $pass, $code);
    }

    /** @return list<int> */
    private function cosignerIds(\WP_User $primary): array
    {
        return array_map(static fn (\WP_User $u): int => (int) $u->ID, CoSign::cosigners((int) $primary->ID));
    }

    private function rememberA(): void
    {
        $tok = CoSign::createChallenge($this->adminA);
        $this->assertSame('ok', $this->call('verify', $tok, CoSign::getChallenge($tok), $this->adminB->user_login, self::PASS, $this->nextAppCode($this->adminB)));
        CoSign::markMfaCompleted($this->adminA->ID, true);
        $this->assertTrue(CoSignMemory::valid($this->adminA));
    }

    // W1: a co-signer's new password never locks the others out.

    public function test_w1_a_new_password_takes_the_app_only_cosigner_out_for_a_day_and_nobody_waits(): void
    {
        $b = $this->resetThroughMailbox($this->adminB, 'B-New-Pass-789!');
        $this->assertTrue(CoSign::credentialsFresh($b->ID));
        $this->assertFalse(CoSign::strongFactor($b), 'the app approves with the password: not today');
        $this->assertSame([], $this->cosignerIds($this->adminA));
        $this->assertFalse(CoSign::requiredFor($this->adminA), 'A is not waiting on someone who cannot approve');
        $this->assertSame('in:' . $this->adminA->ID, $this->login($this->adminA->user_login, self::PASS), 'A logs in (with their own steps)');

        update_user_meta($b->ID, CoSign::META_CRED_CHANGED, time() - DAY_IN_SECONDS - 60);
        $this->assertSame([(int) $b->ID], $this->cosignerIds($this->adminA), 'back the next day');
        $this->assertTrue(CoSign::requiredFor($this->adminA));
    }

    public function test_w1_a_settled_passkey_keeps_the_cosigner_after_a_new_password(): void
    {
        $this->assertSame('ok', Passkeys::add($this->adminB->ID, ['id' => 'w1pk-' . bin2hex(random_bytes(4)), 'key' => 'k', 'count' => 0, 'alg' => -7, 'uv' => true, 'be' => false, 'bs' => false, 'aaguid' => ''], 'W1'));
        $this->settlePasskeys($this->adminB);
        $b = $this->resetThroughMailbox($this->adminB, 'B-New-Pass-789!');
        $this->assertTrue(CoSign::credentialsFresh($b->ID));
        $this->assertTrue(CoSign::strongFactor($b), 'the passkey still approves');
        $this->assertSame([(int) $b->ID], $this->cosignerIds($this->adminA));
    }

    public function test_w1_another_cosigner_still_counts_when_one_changes_password(): void
    {
        $c = $this->user('administrator', 'w3-c-' . bin2hex(random_bytes(2)) . '@example.org');
        $this->giveApp($c);
        $this->resetThroughMailbox($this->adminB, 'B-New-Pass-789!');
        $this->assertSame([(int) $c->ID], $this->cosignerIds($this->adminA));
        $this->assertTrue(CoSign::requiredFor($this->adminA));
        $this->assertSame('ok', $this->verify($this->adminA, $c->user_login, self::PASS, $this->nextAppCode($c)));
    }

    // W2: a password set directly starts the cool-off; a re-hash of the same password does not.

    public function test_w2_wp_set_password_starts_the_24h_cooloff(): void
    {
        wp_set_password('Set-Directly-321!', $this->adminB->ID);
        $b = get_userdata($this->adminB->ID);
        $this->assertTrue(CoSign::credentialsFresh($b->ID));
        $this->assertSame('bad', $this->verify($this->adminA, $b->user_login, 'Set-Directly-321!', $this->nextAppCode($b)));
    }

    public function test_w2_a_rehash_of_the_same_password_is_not_a_change(): void
    {
        global $wp_actions, $wp_version;
        $old = version_compare((string) $wp_version, '6.7', '<');
        $saved = $wp_actions;
        if ($old) {
            // Before WordPress 6.7 the hook has no old hash: a re-hash is told by happening inside a login.
            $wp_actions['wp_authenticate'] = 1;
            unset($wp_actions['wp_login']);
        }
        wp_set_password(self::PASS, $this->adminB->ID);
        $wp_actions = $saved;
        $this->assertFalse(CoSign::credentialsFresh($this->adminB->ID));
        $this->assertSame('ok', $this->verify($this->adminA, $this->adminB->user_login, self::PASS, $this->nextAppCode($this->adminB)));
    }

    // W3: switching the options however it is done forgets every remembered device.

    public function test_w3_remembered_devices_end_when_options_switch_outside_the_screen(): void
    {
        update_option(Mfa::OPTION_ENABLED, 'yes');
        update_option(CoSignMemory::OPTION, 'yes');
        $this->rememberA();
        update_option(CoSign::OPTION_ENABLED, 'no');
        update_option(CoSign::OPTION_ENABLED, 'yes');
        $this->assertFalse(CoSignMemory::valid($this->adminA));

        $this->rememberA();
        update_option(Mfa::OPTION_ENABLED, 'no');
        update_option(Mfa::OPTION_ENABLED, 'yes');
        $this->assertFalse(CoSignMemory::valid($this->adminA));

        $this->rememberA();
        update_option(CoSignMemory::OPTION, 'no');
        update_option(CoSignMemory::OPTION, 'yes');
        $this->assertFalse(CoSignMemory::valid($this->adminA));
    }

    // W4: another plugin's login never uses a remembered device.

    public function test_w4_other_plugin_login_with_remembered_device_still_needs_the_cosignature(): void
    {
        $this->mfaOn();
        update_option(CoSignMemory::OPTION, 'yes');
        $a = $this->adminA;
        add_filter('authenticate', static function ($user, $username) use ($a) {
            return $username === $a->user_login ? $a : $user;
        }, 25, 2);
        $this->rememberA();
        $this->assertStringContainsString('action=' . CoSign::ACTION, $this->login($a->user_login, 'not-the-password'));
        // The same device with A's own password: remembered as before.
        $own = $this->login($a->user_login, self::PASS);
        $this->assertStringNotContainsString('action=' . CoSign::ACTION . '&', $own . '&');
        $this->assertNotSame('err:draco_cosign_page', $own);
    }

    public function test_w4_guard_alone_refuses_other_plugin_login_with_remembered_device(): void
    {
        $this->mfaOn();
        update_option(CoSignMemory::OPTION, 'yes');
        $a = $this->adminA;
        add_filter('authenticate', static fn ($u, $n) => $n === $a->user_login ? $a : $u, 25, 2);
        $this->rememberA();
        remove_filter('authenticate', [CoSign::class, 'atAuthenticate'], CoSign::PRIORITY);
        $this->assertSame('err:draco_cosign_page', $this->login($a->user_login, 'not-the-password'));
    }

    // W5: by hand, every refusal answers the same.

    public function test_w5_hand_cosign_answers_never_describe_the_cosigner(): void
    {
        $c = $this->user('administrator');
        $answers = [$this->verify($this->adminA, 'nobody-' . bin2hex(random_bytes(3)), 'x', '000000')];
        $answers[] = $this->verify($this->adminA, $c->user_login, 'x', '000000');
        $this->giveApp($c, false);
        $answers[] = $this->verify($this->adminA, $c->user_login, 'x', '000000');
        $this->resetThroughMailbox($this->adminB, 'B-New-Pass-789!');
        $answers[] = $this->verify($this->adminA, $this->adminB->user_login, 'x', '000000');
        $this->assertSame(['bad', 'bad', 'bad', 'bad'], $answers);
    }

    public function test_w5_every_hand_refusal_counts_as_a_failed_attempt(): void
    {
        // An administrator without the login app, tried by hand five times: the address is stopped, as for wrong passwords.
        $c = $this->user('administrator');
        $_SERVER['REQUEST_METHOD'] = 'POST';
        $_POST = ['draco_cosign_log' => $c->user_login, 'draco_cosign_pwd' => 'x', 'draco_cosign_code' => '000000'];
        $codes = [];
        for ($i = 0; $i < 6; $i++) {
            $r = CoSign::atAuthenticate($this->adminA, $this->adminA->user_login, self::PASS);
            $codes[] = $r instanceof \WP_Error ? $r->get_error_code() : 'user';
        }
        $this->assertSame(['draco_cosign_fail', 'draco_cosign_fail', 'draco_cosign_fail', 'draco_cosign_fail', 'draco_cosign_fail', 'draco_cosign_locked'], $codes);
    }

    // W6: only cosigners() co-sign by hand.

    public function test_w6_a_custom_role_with_manage_options_does_not_cosign(): void
    {
        $e = $this->user('editor');
        $e->add_cap('manage_options');
        $e = get_userdata($e->ID);
        $this->giveApp($e);
        $this->assertSame('bad', $this->verify($this->adminA, $e->user_login, self::PASS, $this->nextAppCode($e)));
        $this->assertSame('ok', $this->verify($this->adminA, $this->adminB->user_login, self::PASS, $this->nextAppCode($this->adminB)), 'a real co-signer still does');
    }

    // W7: the guard's mark never outlives its sign-in attempt.

    public function test_w7_checked_mark_does_not_reach_a_later_attempt(): void
    {
        $a = $this->adminA;
        $_COOKIE[AUTH_COOKIE] = wp_generate_auth_cookie($a->ID, time() + HOUR_IN_SECONDS, 'auth');
        add_filter('authenticate', 'wp_authenticate_cookie', 30, 3);
        $refuse = static fn ($u) => new \WP_Error('other_plugin', 'no');
        add_filter('authenticate', $refuse, CoSign::PRIORITY, 1);
        $this->assertSame('err:other_plugin', $this->login('', ''));
        remove_filter('authenticate', $refuse, CoSign::PRIORITY);
        remove_filter('authenticate', 'wp_authenticate_cookie', 30);
        $_COOKIE = [];
        $this->assertSame([], (new \ReflectionProperty(CoSign::class, 'checked'))->getValue());
        remove_filter('authenticate', [CoSign::class, 'atAuthenticate'], CoSign::PRIORITY);
        $this->assertSame('err:draco_cosign_page', $this->login($a->user_login, self::PASS));
    }

    public function test_w7_each_attempt_starts_clean(): void
    {
        (new \ReflectionProperty(CoSign::class, 'checked'))->setValue(null, [(int) $this->adminA->ID => true]);
        remove_filter('authenticate', [CoSign::class, 'atAuthenticate'], CoSign::PRIORITY);
        $this->assertSame('err:draco_cosign_page', $this->login($this->adminA->user_login, self::PASS));
    }

    // W8: a recovery-file session never turns into a normal session.

    private function recoverySession(int $userId): string
    {
        update_user_meta($userId, RecoveryFile::META_SESSION, ['until' => time() + 900, 'left' => '', 'since' => time()]);
        $exp = time() + 900;
        $tok = \WP_Session_Tokens::get_instance($userId)->create($exp);
        $_COOKIE[AUTH_COOKIE] = wp_generate_auth_cookie($userId, $exp, 'auth', $tok);
        $_COOKIE[LOGGED_IN_COOKIE] = wp_generate_auth_cookie($userId, $exp, 'logged_in', $tok);

        return $tok;
    }

    public function test_w8_empty_login_in_a_recovery_session_needs_the_cosignature(): void
    {
        $a = $this->adminA;
        $this->recoverySession($a->ID);
        try {
            $r = wp_signon(['user_login' => '', 'user_password' => '', 'remember' => true]);
            $got = $r instanceof \WP_User ? 'in' : 'err:' . $r->get_error_code();
        } catch (\RuntimeException $e) {
            $got = $e->getMessage();
        }
        $this->assertStringContainsString('action=' . CoSign::ACTION, $got);
        $long = array_filter(\WP_Session_Tokens::get_instance($a->ID)->get_all(), static fn (array $s): bool => $s['expiration'] > time() + 7 * DAY_IN_SECONDS);
        $this->assertCount(0, $long, 'no 14-day session');
    }

    public function test_w8_the_end_of_recovery_closes_every_session_opened_during_it(): void
    {
        $a = $this->adminA;
        $mgr = \WP_Session_Tokens::get_instance($a->ID);
        $mgr->create(time() + DAY_IN_SECONDS);
        $all = get_user_meta($a->ID, 'session_tokens', true);
        foreach ($all as $k => $s) {
            $all[$k]['login'] = time() - HOUR_IN_SECONDS;
        }
        update_user_meta($a->ID, 'session_tokens', $all);
        $this->recoverySession($a->ID);
        $mgr->create(time() + 14 * DAY_IN_SECONDS);
        $this->assertCount(3, $mgr->get_all());

        // A new password re-issues the cookie (clear_auth_cookie): the confinement stays.
        do_action('clear_auth_cookie'); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals
        $this->assertNotNull(RecoveryFile::session($a->ID));

        RecoveryFile::onLogout($a->ID);
        $this->assertNull(RecoveryFile::session($a->ID));
        $left = $mgr->get_all();
        $this->assertCount(1, $left, 'only the session from before the recovery');
        $this->assertLessThan(time() - 60, (int) array_values($left)[0]['login']);
    }

    public function test_w8_recovery_expiry_logs_out_and_ends_its_sessions(): void
    {
        $a = $this->adminA;
        $this->recoverySession($a->ID);
        \WP_Session_Tokens::get_instance($a->ID)->create(time() + 14 * DAY_IN_SECONDS);
        update_user_meta($a->ID, RecoveryFile::META_SESSION, ['until' => time() - 1, 'left' => '', 'since' => time() - 900]);
        wp_set_current_user($a->ID);
        try {
            RecoveryFile::confine();
        } catch (\RuntimeException $e) {
            // redirected to the login page
        }
        $this->assertNull(RecoveryFile::session($a->ID));
        $this->assertSame([], \WP_Session_Tokens::get_instance($a->ID)->get_all());
    }

    // Nobody locked out.

    public function test_no_lockout_the_ordinary_paths_still_work(): void
    {
        // A with B (app, settled): co-sign asked, and B co-signs.
        $this->assertStringContainsString('action=' . CoSign::ACTION, $this->login($this->adminA->user_login, self::PASS));
        $this->assertSame('ok', $this->verify($this->adminA, $this->adminB->user_login, self::PASS, $this->nextAppCode($this->adminB)));
        // B, whose only possible approver (A) has no factor: B's own steps only.
        $this->assertFalse(CoSign::requiredFor($this->adminB));
        $this->assertSame('in:' . $this->adminB->ID, $this->login($this->adminB->user_login, self::PASS));
        // This browser's own session, empty form: let through as before.
        $_COOKIE[AUTH_COOKIE] = wp_generate_auth_cookie($this->adminA->ID, time() + HOUR_IN_SECONDS, 'auth');
        add_filter('authenticate', 'wp_authenticate_cookie', 30, 3);
        $this->assertSame('in:' . $this->adminA->ID, $this->login('', ''));
    }
}
