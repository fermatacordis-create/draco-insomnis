<?php

declare(strict_types=1);

namespace Tests\Integration;

use DracoInsomnis\Core\WebAuthn;
use DracoInsomnis\Login\AppFactor;
use DracoInsomnis\Login\CoSign;
use DracoInsomnis\Login\Mfa;
use DracoInsomnis\Login\Passkeys;
use DracoInsomnis\Login\PasskeyScreen;
use Tests\Unit\FakeAuthenticator;

require_once __DIR__ . '/../unit/FakeAuthenticator.php';

/**
 * Regressions for the second independent review of ADR 0022 step 2 (findings A1–A6). Each test is
 * the reviewer's proof of the weakness, turned around: it now shows the weakness is gone.
 */
final class CoSignAudit2Test extends TestCase
{
    private const PASS = 'Long-Pass-123!';
    private \WP_User $adminA;
    private \WP_User $adminB;

    protected function setUp(): void
    {
        parent::setUp();
        $this->adminA = $this->user('administrator', 'rv2-a-' . bin2hex(random_bytes(2)) . '@example.org');
        $this->adminB = $this->user('administrator', 'rv2-b-' . bin2hex(random_bytes(2)) . '@example.org');
        $this->giveApp($this->adminB);
        update_option(CoSign::OPTION_ENABLED, 'yes');
        update_option(Mfa::OPTION_ENABLED, 'no');
        wp_set_current_user(0);
        CoSign::boot();
        Mfa::boot();
    }

    protected function tearDown(): void
    {
        $_POST = [];
        $_COOKIE = [];
        $_SERVER['REQUEST_METHOD'] = 'GET';
        remove_all_filters('wp_redirect');
        parent::tearDown();
    }

    /** @param mixed ...$args */
    private function call(string $class, string $method, ...$args)
    {
        $m = new \ReflectionMethod($class, $method);
        $m->setAccessible(true);

        return $m->invoke(null, ...$args);
    }

    private function linkTo(string $email): string
    {
        $mails = $this->mailsTo($email);
        $last = end($mails);
        $this->assertNotFalse($last, 'no mail to ' . $email);
        $this->assertSame(1, preg_match('/[?&;]t=([a-f0-9]{32})/', html_entity_decode($last['message']), $m));

        return $m[1];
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

    /** A passkey added to $who from the Passkeys screen, with only a session (as the reviewer did). */
    private function addPasskey(\WP_User $who): FakeAuthenticator
    {
        wp_set_current_user($who->ID);
        $auth = new FakeAuthenticator();
        [$client, $att] = $auth->create(Passkeys::newChallenge('reg_' . $who->ID), WebAuthn::originOf(home_url()), (string) wp_parse_url(home_url(), PHP_URL_HOST), 0x05);
        $_POST = ['pk_id' => $auth->idB64(), 'pk_client' => WebAuthn::b64u($client), 'pk_attestation' => WebAuthn::b64u($att), 'name' => 'new'];
        $this->assertSame('added', $this->call(PasskeyScreen::class, 'add', $who));
        $_POST = [];
        $auth->handle = Passkeys::handle($who->ID);
        wp_set_current_user(0);

        return $auth;
    }

    private function approveWithPasskey(\WP_User $who, FakeAuthenticator $auth, string $key): string
    {
        [$c, $ad, $sig] = $auth->get(Passkeys::newChallenge('cosign_ap_' . $key), WebAuthn::originOf(home_url()), (string) wp_parse_url(home_url(), PHP_URL_HOST), 0x05);
        $_POST = ['pk_id' => $auth->idB64(), 'pk_client' => WebAuthn::b64u($c), 'pk_auth' => WebAuthn::b64u($ad), 'pk_sig' => WebAuthn::b64u($sig), 'pk_handle' => (string) $auth->handle];
        try {
            return (string) $this->call(CoSign::class, 'approverConfirmed', $who, $key);
        } finally {
            $_POST = [];
        }
    }

    // ── A1 (high): a passkey added with a session approved at once ──────────────────────────

    public function test_a1_a_passkey_added_today_does_not_approve(): void
    {
        update_option(Mfa::OPTION_ENABLED, 'yes');
        $token = CoSign::createChallenge($this->adminA);
        $row = CoSign::getChallenge($token);
        $this->assertSame('sent', CoSign::requestApprovalResult($token, $row, false));
        $secret = $this->linkTo($this->adminB->user_email);
        $b = $this->resetThroughMailbox($this->adminB, 'Attacker-Chosen-9!');
        $auth = $this->addPasskey($b);

        $this->assertSame('young', $this->approveWithPasskey($b, $auth, hash('sha256', $secret)), 'the passkey added today');
        $this->assertFalse(CoSign::satisfiedFor($this->adminA->ID));
    }

    public function test_a1_the_same_passkey_approves_once_it_is_a_day_old(): void
    {
        $auth = $this->addPasskey($this->adminB);
        $this->settlePasskeys($this->adminB);
        $this->assertSame('ok', $this->approveWithPasskey($this->adminB, $auth, str_repeat('d', 64)), 'no lockout: an older passkey approves');
    }

    public function test_a1_a_passkey_held_before_the_reset_still_approves_that_day(): void
    {
        $auth = $this->addPasskey($this->adminB);
        $this->settlePasskeys($this->adminB);
        $b = $this->resetThroughMailbox($this->adminB, 'New-Pass-456!');
        $this->assertTrue(CoSign::credentialsFresh($b->ID));
        $this->assertSame('ok', $this->approveWithPasskey($b, $auth, str_repeat('e', 64)));
    }

    public function test_a1_a_login_app_switched_on_today_neither_approves_nor_co_signs(): void
    {
        AppFactor::disable($this->adminB->ID);
        $this->giveApp($this->adminB, false);
        $_POST = ['approver_pwd' => self::PASS, 'approver_code' => $this->nextAppCode($this->adminB)];
        $this->assertSame('young', $this->call(CoSign::class, 'approverConfirmed', $this->adminB, str_repeat('f', 64)));
        $_POST = [];
        $tok = CoSign::createChallenge($this->adminA);
        $this->assertSame('bad', $this->call(CoSign::class, 'verify', $tok, CoSign::getChallenge($tok), $this->adminB->user_login, self::PASS, $this->nextAppCode($this->adminB)), 'refused; the answer does not say why (W5)');
        $this->assertFalse(CoSign::strongFactor($this->adminB));
    }

    public function test_a1_nobody_is_locked_out_while_the_only_approver_factor_is_new(): void
    {
        AppFactor::disable($this->adminB->ID);
        $this->giveApp($this->adminB, false);
        $this->assertSame([], CoSign::cosigners($this->adminA->ID));
        $this->assertFalse(CoSign::requiredFor($this->adminA), 'A keeps their own two steps for that day');
        $this->assertInstanceOf(\WP_User::class, wp_authenticate($this->adminA->user_login, self::PASS));
    }

    // ── A2 (medium): fail-closed only with the e-mail code on ───────────────────────────────

    public function test_a2_without_the_cosign_filter_and_with_mfa_off_the_password_alone_is_refused(): void
    {
        $this->assertTrue(CoSign::requiredFor($this->adminA));
        remove_filter('authenticate', [CoSign::class, 'atAuthenticate'], CoSign::PRIORITY);
        $r = wp_authenticate($this->adminA->user_login, self::PASS);
        $this->assertInstanceOf(\WP_Error::class, $r);
        $this->assertSame('draco_cosign_page', $r->get_error_code());
    }

    public function test_a2_the_guard_lets_through_administrators_who_need_no_cosignature(): void
    {
        remove_filter('authenticate', [CoSign::class, 'atAuthenticate'], CoSign::PRIORITY);
        $this->assertFalse(CoSign::requiredFor($this->adminB), 'A has no factor: nobody co-signs for B');
        $this->assertInstanceOf(\WP_User::class, wp_authenticate($this->adminB->user_login, self::PASS));
    }

    // ── A3 (medium): a login proved by another plugin skipped the co-signature ──────────────

    public function test_a3_a_login_proved_by_other_means_still_needs_the_cosignature(): void
    {
        $a = $this->adminA;
        add_filter('authenticate', static function ($user, $username) use ($a) {
            return $username === $a->user_login ? $a : $user;
        }, 25, 2);
        add_filter('wp_redirect', static function (string $to): string {
            throw new \RuntimeException('redirect:' . $to);
        });
        try {
            wp_authenticate($a->user_login, 'not-the-password');
            $this->fail('the login went through without a co-signature');
        } catch (\RuntimeException $e) {
            $this->assertStringContainsString('action=' . CoSign::ACTION, $e->getMessage(), 'sent to the co-signature page');
        }
        $this->assertFalse(CoSign::satisfiedFor($a->ID));
    }

    public function test_a3_the_session_this_browser_already_has_is_not_asked_again(): void
    {
        $cookie = wp_generate_auth_cookie($this->adminA->ID, time() + HOUR_IN_SECONDS, 'auth');
        $_COOKIE[AUTH_COOKIE] = $cookie;
        add_filter('authenticate', 'wp_authenticate_cookie', 30, 3); // what wp_signon() adds
        $r = wp_authenticate('', '');
        remove_filter('authenticate', 'wp_authenticate_cookie', 30);
        $this->assertInstanceOf(\WP_User::class, $r);
        $this->assertSame($this->adminA->ID, $r->ID);
    }

    // ── A4 (low): the hand co-signature told a right password from a wrong one ──────────────

    public function test_a4_a_right_password_with_a_wrong_code_answers_like_a_wrong_password(): void
    {
        $tok = CoSign::createChallenge($this->adminA);
        $row = CoSign::getChallenge($tok);
        for ($i = 0; $i < 6; $i++) {
            $this->assertSame('bad', $this->call(CoSign::class, 'verify', $tok, $row, $this->adminB->user_login, self::PASS, '000000'));
        }
        $this->assertSame('bad', $this->call(CoSign::class, 'verify', $tok, $row, $this->adminB->user_login, 'anything', '000000'), 'no lock reveals the password');
        $this->assertFalse(AppFactor::loginBlocked($this->adminB->ID), 'B\'s own login app stays open');
    }

    // ── A5 (low): creating the e-mail-code option kept pending co-signatures ────────────────

    public function test_a5_creating_or_deleting_the_mfa_option_ends_the_grant(): void
    {
        delete_option(Mfa::OPTION_ENABLED);
        $tok = CoSign::createChallenge($this->adminA);
        $this->assertSame('ok', $this->call(CoSign::class, 'verify', $tok, CoSign::getChallenge($tok), $this->adminB->user_login, self::PASS, $this->nextAppCode($this->adminB)));
        $this->assertTrue(CoSign::satisfiedFor($this->adminA->ID));
        update_option(Mfa::OPTION_ENABLED, 'yes');
        $this->assertFalse(CoSign::satisfiedFor($this->adminA->ID), 'created the first time');

        $tok = CoSign::createChallenge($this->adminA);
        $this->assertSame('ok', $this->call(CoSign::class, 'verify', $tok, CoSign::getChallenge($tok), $this->adminB->user_login, self::PASS, $this->nextAppCode($this->adminB)));
        delete_option(Mfa::OPTION_ENABLED);
        $this->assertFalse(CoSign::satisfiedFor($this->adminA->ID), 'deleted');
    }

    // ── A6 (low): inline failures named only the account signing in ─────────────────────────

    public function test_a6_inline_cosign_failure_reports_the_cosigner_too(): void
    {
        $seen = [];
        add_action('wp_login_failed', static function ($login) use (&$seen): void {
            $seen[] = $login;
        });
        $_SERVER['REQUEST_METHOD'] = 'POST';
        $_POST = ['draco_cosign_log' => $this->adminB->user_login, 'draco_cosign_pwd' => 'Wrong-For-B', 'draco_cosign_code' => '000000'];
        $r = wp_authenticate($this->adminA->user_login, self::PASS);
        $this->assertInstanceOf(\WP_Error::class, $r);
        $this->assertContains($this->adminB->user_login, $seen);
        $this->assertContains($this->adminA->user_login, $seen);
    }
}
