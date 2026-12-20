<?php

declare(strict_types=1);

namespace Tests\Integration;

use DracoInsomnis\Login\CoSign;
use DracoInsomnis\Login\Mfa;

/**
 * Regressions for the external review of ADR 0022 (findings 1–7). Each test is the original
 * proof of the weakness, turned around: it now shows the weakness is gone.
 */
final class CoSignAuditTest extends TestCase
{
    private const PASS = 'Long-Pass-123!';
    private \WP_User $adminA;
    private \WP_User $adminB;

    protected function setUp(): void
    {
        parent::setUp();
        $this->adminA = $this->user('administrator', 'rev-a-' . bin2hex(random_bytes(2)) . '@example.org');
        $this->adminB = $this->user('administrator', 'rev-b-' . bin2hex(random_bytes(2)) . '@example.org');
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
        unset($_SERVER['HTTP_ORIGIN']);
        $_SERVER['REQUEST_METHOD'] = 'GET';
        $_SERVER['REMOTE_ADDR'] = '127.0.0.1';
        parent::tearDown();
    }

    /** @param mixed ...$args */
    private function call(string $method, ...$args)
    {
        $m = new \ReflectionMethod(CoSign::class, $method);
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

    /** @param array<string, string> $post */
    private function confirm(\WP_User $approver, array $post): string
    {
        $_POST = $post;
        try {
            return (string) $this->call('approverConfirmed', $approver, str_repeat('c', 64));
        } finally {
            $_POST = [];
        }
    }

    /** B's mailbox, as an attacker reading it would use it: a password reset, and the new password. */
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

    // ── Finding 1 (high): the approver's mailbox was enough ─────────────────────────────

    public function test_f1_a_password_reset_from_the_mailbox_never_approves(): void
    {
        update_option(Mfa::OPTION_ENABLED, 'yes');
        $token = CoSign::createChallenge($this->adminA);
        $row = CoSign::getChallenge($token);
        $this->assertSame('sent', CoSign::requestApprovalResult($token, $row, false));
        $secret = $this->linkTo($this->adminB->user_email);
        $b = $this->resetThroughMailbox($this->adminB, 'Attacker-Chosen-9!');

        $this->assertNotSame('ok', $this->confirm($b, ['approver_pwd' => 'Attacker-Chosen-9!']), 'the new password alone');
        $this->assertSame('fresh', $this->confirm($b, ['approver_pwd' => 'Attacker-Chosen-9!', 'approver_code' => $this->nextAppCode($b)]), 'not even with a code, the day of the reset');
        wp_set_current_user($b->ID);
        $this->assertNotSame('ok', $this->confirm($b, []), 'nor a session opened with it');
        wp_set_current_user(0);
        $this->assertFalse(CoSign::satisfiedFor($this->adminA->ID));
        $this->assertNotSame('', $secret);
    }

    public function test_f1_a_password_and_the_login_app_approve_when_nothing_changed(): void
    {
        $this->assertSame('ok', $this->confirm($this->adminB, ['approver_pwd' => self::PASS, 'approver_code' => $this->nextAppCode($this->adminB)]));
    }

    public function test_f1_a_new_password_or_email_waits_a_day(): void
    {
        $this->assertFalse(CoSign::credentialsFresh($this->adminB->ID));
        wp_update_user(['ID' => $this->adminB->ID, 'user_pass' => 'Another-Long-Pass-7!']);
        $this->assertTrue(CoSign::credentialsFresh($this->adminB->ID), 'password changed in the profile');
        update_user_meta($this->adminB->ID, CoSign::META_CRED_CHANGED, time() - CoSign::CRED_COOLOFF - 1);
        $this->assertFalse(CoSign::credentialsFresh($this->adminB->ID), 'a day later');
        wp_update_user(['ID' => $this->adminB->ID, 'user_email' => 'rev-b-new-' . bin2hex(random_bytes(2)) . '@example.org']);
        $this->assertTrue(CoSign::credentialsFresh($this->adminB->ID), 'e-mail changed');
        update_user_meta($this->adminB->ID, CoSign::META_CRED_CHANGED, time() - CoSign::CRED_COOLOFF - 1);
        wp_update_user(['ID' => $this->adminB->ID, 'display_name' => 'Just a name']);
        $this->assertFalse(CoSign::credentialsFresh($this->adminB->ID), 'other profile changes do not count');
    }

    public function test_f1_hand_cosign_needs_the_login_app_code(): void
    {
        $c = CoSign::createChallenge($this->adminA);
        $row = CoSign::getChallenge($c);
        $this->assertSame('bad', $this->call('verify', $c, $row, $this->adminB->user_login, self::PASS, ''), 'password alone');
        $this->assertSame('bad', $this->call('verify', $c, $row, $this->adminB->user_login, self::PASS, '123456'), 'wrong code');
        $this->assertFalse(CoSign::satisfiedFor($this->adminA->ID));
        $this->assertSame('ok', $this->call('verify', $c, $row, $this->adminB->user_login, self::PASS, $this->nextAppCode($this->adminB)));
        CoSign::clearSatisfied($this->adminA->ID);
    }

    public function test_f1_only_administrators_with_a_passkey_or_the_app_count_and_nobody_is_locked_out(): void
    {
        $weak = $this->user('administrator', 'rev-c-' . bin2hex(random_bytes(2)) . '@example.org');
        $ids = array_map(static fn (\WP_User $u): int => (int) $u->ID, CoSign::cosigners($this->adminA->ID));
        $this->assertContains((int) $this->adminB->ID, $ids);
        $this->assertNotContains((int) $weak->ID, $ids, 'no passkey, no app: cannot approve');
        $c = CoSign::createChallenge($this->adminA);
        $this->assertSame('bad', $this->call('verify', $c, CoSign::getChallenge($c), $weak->user_login, self::PASS, ''), 'refused, with the same answer as a wrong password (W5)');

        // B is the only one who can approve: A needs B. B's only possible approver has no factor: B keeps their own steps.
        $this->assertTrue(CoSign::requiredFor($this->adminA));
        $this->assertFalse(CoSign::requiredFor($this->adminB), 'never locked out waiting for someone who cannot approve');
        $this->assertTrue(CoSign::requiredFor($weak), 'the weak account is still co-signed by B');
    }

    // ── Finding 2 (medium): cross-site posts to the approve page ─────────────────────────

    public function test_f2_answers_only_count_from_the_approval_page_in_that_browser(): void
    {
        $key = str_repeat('d', 64);
        $mark = str_repeat('e', 32);
        $proof = (string) $this->call('pageProof', $key, $mark);
        $_POST = ['ap' => $proof];
        $this->assertFalse((bool) $this->call('fromThisPage', $key), 'no mark: posted from elsewhere');
        $_COOKIE['draco_cosign_ap'] = $mark;
        $this->assertTrue((bool) $this->call('fromThisPage', $key));
        $_POST = ['ap' => (string) $this->call('pageProof', str_repeat('f', 64), $mark)];
        $this->assertFalse((bool) $this->call('fromThisPage', $key), 'the field of another link');
        $_POST = ['ap' => $proof];
        $_SERVER['HTTP_ORIGIN'] = 'https://evil.example';
        $this->assertFalse((bool) $this->call('fromThisPage', $key), 'another origin');
        $_SERVER['HTTP_ORIGIN'] = 'null';
        $this->assertFalse((bool) $this->call('fromThisPage', $key), 'an opaque origin');
        $_SERVER['HTTP_ORIGIN'] = rtrim(site_url(), '/');
        $this->assertTrue((bool) $this->call('fromThisPage', $key), 'this site');
    }

    // ── Finding 3 (medium-low): limits per single IPv6 address, failures not reported ────

    public function test_f3_the_limit_covers_the_whole_ipv6_64(): void
    {
        $_SERVER['REMOTE_ADDR'] = '2001:db8:1:2::1';
        for ($i = 0; $i < 5; $i++) {
            $this->call('recordFail');
        }
        $this->assertTrue((bool) $this->call('blocked'));
        $_SERVER['REMOTE_ADDR'] = '2001:db8:1:2:ffff::9';
        $this->assertTrue((bool) $this->call('blocked'), 'another address of the same /64');
        $_SERVER['REMOTE_ADDR'] = '2001:db8:1:3::1';
        $this->assertFalse((bool) $this->call('blocked'), 'a different /64');
        $_SERVER['REMOTE_ADDR'] = '198.51.100.7';
        $this->assertFalse((bool) $this->call('blocked'), 'IPv4 stays per address');
    }

    public function test_f3_failures_are_reported_and_counted_per_account(): void
    {
        $seen = [];
        add_action('wp_login_failed', static function ($login) use (&$seen): void {
            $seen[] = $login;
        });
        $this->call('recordFail', $this->adminB, $this->adminB->user_login);
        $this->assertSame([$this->adminB->user_login], $seen, 'WordPress and lockout tools see it');
        for ($i = 0; $i < 9; $i++) {
            $_SERVER['REMOTE_ADDR'] = '203.0.113.' . (10 + $i);
            $this->call('recordFail', $this->adminB, '');
        }
        $this->assertCount(1, $seen, 'no report when WordPress reports the attempt itself');
        $this->assertTrue((bool) $this->call('accountBlocked', $this->adminB->ID), 'ten failures from ten addresses');
        $this->assertSame('locked', $this->confirm($this->adminB, ['approver_pwd' => self::PASS, 'approver_code' => $this->nextAppCode($this->adminB)]));
    }

    // ── Finding 4 (low): a rejection could be undone by asking again ─────────────────────

    public function test_f4_it_was_not_me_is_final(): void
    {
        $token = CoSign::createChallenge($this->adminA);
        $row = CoSign::getChallenge($token);
        $this->assertSame('sent', CoSign::requestApprovalResult($token, $row, false));
        $this->assertSame('deny', CoSign::decide($this->linkTo($this->adminB->user_email), 'deny'));
        $this->mails = [];
        $this->assertSame('denied', CoSign::requestApprovalResult($token, $row, false), 'the same sign-in cannot ask again');
        $this->assertSame([], $this->mailsTo($this->adminB->user_email));
        $fresh = CoSign::createChallenge($this->adminA);
        $this->assertSame('denied', CoSign::requestApprovalResult($fresh, CoSign::getChallenge($fresh), false), 'nor a new login straight away');
        $this->assertFalse((bool) $this->call('acceptMailApproval', $token, $row));
        delete_transient('draco_cosign_denied_' . $this->adminA->ID);
        $this->assertSame('sent', CoSign::requestApprovalResult($fresh, CoSign::getChallenge($fresh), false), 'after the pause');
    }

    // ── Finding 5 (low): the co-signature outlived its sign-in ───────────────────────────

    public function test_f5_the_cosignature_is_spent_by_the_session_it_opened(): void
    {
        $_SERVER['REQUEST_METHOD'] = 'POST';
        $_POST = ['draco_cosign_log' => $this->adminB->user_login, 'draco_cosign_pwd' => self::PASS, 'draco_cosign_code' => $this->nextAppCode($this->adminB)];
        $u = CoSign::afterPrimaryPassword($this->adminA, self::PASS);
        $_POST = [];
        $_SERVER['REQUEST_METHOD'] = 'GET';
        $this->assertInstanceOf(\WP_User::class, $u);
        $p = new \ReflectionProperty(CoSign::class, 'grant');
        $p->setAccessible(true);
        $grant = (string) $p->getValue();
        $this->assertTrue(CoSign::satisfiedFor($this->adminA->ID));
        do_action('wp_login', $this->adminA->user_login, $this->adminA);
        // The next request of that browser: only the cookie is left.
        $p->setValue(null, '');
        $_COOKIE['draco_cosign_grant'] = $grant;
        $this->assertFalse(CoSign::satisfiedFor($this->adminA->ID), 'the next login is co-signed again');
    }

    public function test_f5_switching_cosign_or_the_email_code_ends_what_was_pending(): void
    {
        $token = CoSign::createChallenge($this->adminA);
        $row = CoSign::getChallenge($token);
        $this->assertNotNull($row);
        $this->assertSame('sent', CoSign::requestApprovalResult($token, $row, false));
        $secret = $this->linkTo($this->adminB->user_email);
        $this->assertSame('ok', $this->call('verify', $token, $row, $this->adminB->user_login, self::PASS, $this->nextAppCode($this->adminB)));
        $this->assertTrue(CoSign::satisfiedFor($this->adminA->ID));
        update_option(Mfa::OPTION_ENABLED, 'yes');
        $this->assertFalse(CoSign::satisfiedFor($this->adminA->ID), 'the co-signature');
        $this->assertNull(CoSign::getChallenge($token), 'the challenge');
        $this->assertSame('', CoSign::decide($secret, 'approve'), 'the approval link');
    }

    // ── Finding 6 (low): MFA let the password in if the co-sign filter was removed ───────

    public function test_f6_without_the_cosign_filter_the_password_alone_is_refused(): void
    {
        update_option(Mfa::OPTION_ENABLED, 'yes');
        Mfa::boot();
        remove_filter('authenticate', [CoSign::class, 'atAuthenticate'], CoSign::PRIORITY);
        $r = wp_authenticate($this->adminA->user_login, self::PASS);
        $this->assertInstanceOf(\WP_Error::class, $r);
        $this->assertSame('draco_cosign_page', $r->get_error_code());
        $this->assertFalse(is_user_logged_in());
    }

    // ── Finding 7 (low): passwords with quotes or backslashes never co-signed ────────────

    public function test_f7_passwords_with_quotes_and_backslashes_cosign(): void
    {
        foreach (["it's-Long-123", 'back\\slash-Long-123', 'quote"d-Long-123'] as $plain) {
            $c = $this->user('administrator', 'rev-q-' . bin2hex(random_bytes(2)) . '@example.org', $plain);
            $this->giveApp($c);
            $token = CoSign::createChallenge($this->adminA);
            // As wp-login.php delivers it: with WordPress's added slashes.
            $this->assertSame('ok', $this->call('verify', $token, CoSign::getChallenge($token), $c->user_login, addslashes($plain), $this->nextAppCode($c)), 'typed: ' . $plain);
            CoSign::clearSatisfied($this->adminA->ID);
            // Saved from the profile screen, WordPress hashes the slashed form: that one works too.
            wp_set_password(addslashes($plain), $c->ID);
            // A new password waits a day before it approves (W2): saved two days ago.
            $this->assertTrue(CoSign::credentialsFresh($c->ID));
            update_user_meta($c->ID, CoSign::META_CRED_CHANGED, time() - 2 * DAY_IN_SECONDS);
            $c = get_userdata($c->ID);
            $token = CoSign::createChallenge($this->adminA);
            $this->assertSame('ok', $this->call('verify', $token, CoSign::getChallenge($token), $c->user_login, addslashes($plain), $this->nextAppCode($c)), 'saved slashed: ' . $plain);
            CoSign::clearSatisfied($this->adminA->ID);
            $this->assertSame('ok', $this->confirm($c, ['approver_pwd' => addslashes($plain), 'approver_code' => $this->nextAppCode($c)]), 'approval page: ' . $plain);
        }
    }
}
