<?php

declare(strict_types=1);

namespace Tests\Integration;

use DracoInsomnis\Login\AccountLock;
use DracoInsomnis\Login\Challenge;
use DracoInsomnis\Login\CoSign;
use DracoInsomnis\Login\Mfa;
use DracoInsomnis\Login\Recovery;
use DracoInsomnis\Login\TrustedDevice;
use DracoInsomnis\Shield\Store;

final class CoSignTest extends TestCase
{
    private \WP_User $adminA;
    private \WP_User $adminB;

    protected function setUp(): void
    {
        parent::setUp();
        $this->adminA = $this->user('administrator', 'admin-a-' . bin2hex(random_bytes(2)) . '@example.org');
        $this->adminB = $this->user('administrator', 'admin-b-' . bin2hex(random_bytes(2)) . '@example.org');
        // Only an administrator with a passkey or the login app co-signs (ADR 0022, step 2).
        $this->giveApp($this->adminB);
        update_option(CoSign::OPTION_ENABLED, 'yes');
        update_option(Mfa::OPTION_ENABLED, 'no');
        wp_set_current_user(0);
        CoSign::boot();
        Mfa::boot();
    }

    /** @return array{primary_user_id: int, auth_id: string, created_at: int, ip: string, ua_hash: string, token: string} */
    private function challenge(): array
    {
        $token = CoSign::createChallenge($this->adminA);
        $row = CoSign::getChallenge($token);
        $this->assertNotNull($row);

        return $row + ['token' => $token];
    }

    /** $code null: a fresh backup code of the account named by $login, when it has the app. */
    private function verify(string $token, array $row, string $login, string $password, ?string $code = null): string
    {
        $m = new \ReflectionMethod(CoSign::class, 'verify');
        $m->setAccessible(true);
        if ($code === null) {
            $who = is_email($login) ? get_user_by('email', $login) : get_user_by('login', $login);
            $code = $who instanceof \WP_User && isset($this->backupCodes[(int) $who->ID]) ? $this->nextAppCode($who) : '';
        }

        return (string) $m->invoke(null, $token, $row, $login, $password, $code);
    }

    /** @return array<string, mixed> */
    private function fields(string $endpoint): array
    {
        $events = Store::recentWhere($endpoint);
        $this->assertNotEmpty($events, $endpoint);

        return json_decode((string) ($events[0]['fields'] ?? '{}'), true) ?: [];
    }

    private function assertNoSession(): void
    {
        $this->assertSame(0, get_current_user_id());
        $this->assertFalse(is_user_logged_in());
        $this->assertSame([], Store::recentWhere('login:session'));
    }

    /** Recovery e-mails 1, 2 and 3 of admin A. */
    private function recoveryMailboxes(int $count = 3): void
    {
        update_user_meta($this->adminA->ID, Recovery::META_LIST, array_slice(['r1@example.org', 'r2@example.org', 'r3@example.org'], 0, $count));
    }

    /** The secret of the approval link sent to $email. */
    private function linkSentTo(string $email): string
    {
        $mails = $this->mailsTo($email);
        $this->assertCount(1, $mails, 'one approval mail to ' . $email);
        $this->assertSame(1, preg_match('/[?&;]t=([a-f0-9]{32})/', html_entity_decode($mails[0]['message']), $m), 'no approval link in the mail');

        return $m[1];
    }

    private function acceptMail(string $token, array $row): bool
    {
        $m = new \ReflectionMethod(CoSign::class, 'acceptMailApproval');
        $m->setAccessible(true);

        return (bool) $m->invoke(null, $token, $row);
    }

    public function test_each_administrator_gets_a_one_time_link_and_one_approval_spends_them_all(): void
    {
        $this->recoveryMailboxes();
        $adminC = $this->user('administrator', 'admin-c-' . bin2hex(random_bytes(2)) . '@example.org');
        $this->giveApp($adminC);
        $c = $this->challenge();
        $this->assertTrue(CoSign::requestApproval($c['token'], $c, false));
        foreach (['r1@example.org', 'r2@example.org', 'r3@example.org'] as $recovery) {
            $this->assertSame([], $this->mailsTo($recovery), 'recovery e-mails never co-sign: ' . $recovery);
        }
        $b = $this->linkSentTo($this->adminB->user_email);
        $cc = $this->linkSentTo($adminC->user_email);
        $this->assertNotSame($b, $cc, 'each administrator has their own link');
        $this->assertFalse($this->acceptMail($c['token'], $c), 'nothing approved yet');

        $this->assertSame('', CoSign::decide(str_repeat('b', 32), 'approve'), 'a guessed link does nothing');
        $this->assertSame('approve', CoSign::decide($cc, 'approve'));
        $this->assertSame('', CoSign::decide($b, 'deny'), 'the other link is spent');
        $this->assertSame('', CoSign::decide($cc, 'approve'), 'a link works once');

        $this->assertTrue($this->acceptMail($c['token'], $c));
        $this->assertTrue(CoSign::satisfiedFor($this->adminA->ID));
        $f = $this->fields('login:cosign_success');
        $this->assertSame($adminC->ID, (int) ($f['cosigner_user_id'] ?? 0), 'the log keeps fields as text');
        $this->assertSame($c['auth_id'], $f['auth_id'] ?? '');
        $this->assertNoSession();
        CoSign::clearSatisfied($this->adminA->ID);
    }

    public function test_a_rejection_from_the_mailbox_stops_the_sign_in(): void
    {
        $c = $this->challenge();
        $this->assertTrue(CoSign::requestApproval($c['token'], $c, false));
        $this->assertSame('deny', CoSign::decide($this->linkSentTo($this->adminB->user_email), 'deny'));
        $this->assertFalse($this->acceptMail($c['token'], $c));
        $this->assertFalse(CoSign::satisfiedFor($this->adminA->ID));
        $this->assertNoSession();
    }

    public function test_an_approval_does_not_travel_to_another_address(): void
    {
        $c = $this->challenge();
        $this->assertTrue(CoSign::requestApproval($c['token'], $c, false));
        $this->assertSame('approve', CoSign::decide($this->linkSentTo($this->adminB->user_email), 'approve'));
        $ip = $_SERVER['REMOTE_ADDR'] ?? null;
        $_SERVER['REMOTE_ADDR'] = '203.0.113.99';
        $this->assertFalse($this->acceptMail($c['token'], $c), 'approved, but asked from another address');
        if ($ip === null) {
            unset($_SERVER['REMOTE_ADDR']);
        } else {
            $_SERVER['REMOTE_ADDR'] = $ip;
        }
        $this->assertFalse(CoSign::satisfiedFor($this->adminA->ID));
        $this->assertNull(CoSign::getChallenge($c['token']), 'the challenge is gone');
    }

    public function test_mail_approval_needs_someone_to_receive_it(): void
    {
        $this->recoveryMailboxes(1);
        $c = $this->challenge();
        $this->assertSame([], CoSign::approvers($this->adminA->ID));
        $this->assertTrue(CoSign::requestApproval($c['token'], $c, false), 'admin B receives the link');
        $this->assertSame([], $this->mailsTo('r1@example.org'), 'recovery e-mail 1 is for codes, not approvals');
        $this->assertCount(1, $this->mailsTo($this->adminB->user_email));
        $this->assertTrue(CoSign::reachableFor($this->adminA), 'admin B can still co-sign');
        // Admin A alone: every other administrator (the test site has its own) becomes an editor for a moment.
        $others = get_users(['role' => 'administrator', 'exclude' => [$this->adminA->ID]]);
        foreach ($others as $other) {
            $other->set_role('editor');
        }
        try {
            $this->mails = [];
            $alone = $this->challenge();
            $this->assertSame([], CoSign::recipients($this->adminA->ID));
            $this->assertSame('none', CoSign::requestApprovalResult($alone['token'], $alone, false), 'nobody to send it to');
            $this->assertSame([], $this->mails);
            $f = $this->fields('login:cosign_mail');
            $this->assertSame('none', $f['result'] ?? '');
            $this->assertSame($this->adminA->ID, (int) ($f['requester_user_id'] ?? 0));
            $this->assertFalse(CoSign::reachableFor($this->adminA), 'alone');
            $this->recoveryMailboxes(3);
            $this->assertFalse(CoSign::reachableFor($this->adminA), 'recovery e-mails do not co-sign');
            $this->assertSame([], CoSign::recipients($this->adminA->ID));
            // Alone, co-sign does not apply: the administrator keeps their own steps, never locked out.
            $this->assertFalse(CoSign::requiredFor($this->adminA));
            $this->assertSame($this->adminA, CoSign::afterPrimaryPassword($this->adminA, 'Long-Pass-123!'));
            $this->assertNoSession();
        } finally {
            foreach ($others as $other) {
                $other->set_role('administrator');
            }
        }
    }

    public function test_approval_mails_are_limited_per_hour(): void
    {
        $this->recoveryMailboxes();
        $c = $this->challenge();
        for ($i = 0; $i < 3; $i++) {
            $this->assertTrue(CoSign::requestApproval($c['token'], $c, false), 'request ' . ($i + 1));
        }
        $this->assertSame('limit', CoSign::requestApprovalResult($c['token'], $c, false), 'the fourth in an hour');
    }

    /** masajesmenorca.es, 18-dic: an administrator without recovery e-mails 2 and 3 got no link at all. */
    public function test_the_approval_link_goes_to_the_other_administrators(): void
    {
        $c = $this->challenge();
        $this->assertSame([], CoSign::approvers($this->adminA->ID), 'no recovery e-mails 2 or 3');
        $users = array_column(CoSign::recipients($this->adminA->ID), 'user');
        $this->assertContains($this->adminB->ID, $users);
        $this->assertNotContains($this->adminA->ID, $users, 'never the account that signs in');

        $this->assertSame('sent', CoSign::requestApprovalResult($c['token'], $c, false));
        $this->assertSame([], $this->mailsTo($this->adminA->user_email), 'the account signing in gets no link');
        $link = $this->linkSentTo($this->adminB->user_email);
        $this->assertStringContainsString('another administrator', html_entity_decode($this->mailsTo($this->adminB->user_email)[0]['message']));
        $f = $this->fields('login:cosign_mail');
        $this->assertSame('sent', $f['result'] ?? '');
        $this->assertSame($this->adminA->ID, (int) ($f['requester_user_id'] ?? 0));
        $this->assertStringContainsString('admin:' . $this->adminB->ID, (string) ($f['delivered'] ?? ''));

        $this->assertSame('approve', CoSign::decide($link, 'approve'));
        $d = $this->fields('login:cosign_decision');
        $this->assertSame($this->adminB->ID, (int) ($d['approver_user_id'] ?? 0));
        $this->assertSame($this->adminA->ID, (int) ($d['requester_user_id'] ?? 0));
        $this->assertSame('approve', $d['decision'] ?? '');
        $this->assertSame($c['auth_id'], $d['auth_id'] ?? '');

        $this->assertTrue($this->acceptMail($c['token'], $c));
        $this->assertTrue(CoSign::satisfiedFor($this->adminA->ID));
        $s = $this->fields('login:cosign_success');
        $this->assertSame($this->adminB->ID, (int) ($s['cosigner_user_id'] ?? 0));
        $this->assertSame(strtolower($this->adminB->user_email), $s['cosigner_email'] ?? '');
        $this->assertSame(0, (int) ($s['recovery_slot'] ?? -1));
        $this->assertNoSession();
        CoSign::clearSatisfied($this->adminA->ID);
    }

    /** Owner, 19-dic: recovery e-mails 2 and 3 may be the same person's other mailboxes, so they never co-sign. */
    public function test_recovery_mailboxes_never_receive_the_link(): void
    {
        update_user_meta($this->adminA->ID, Recovery::META_LIST, ['r1@example.org', 'a-personal@example.org', 'r3@example.org']);
        $c = $this->challenge();
        $this->assertSame('sent', CoSign::requestApprovalResult($c['token'], $c, false));
        $this->assertSame([], $this->mailsTo('a-personal@example.org'));
        $this->assertSame([], $this->mailsTo('r3@example.org'));
        $this->linkSentTo($this->adminB->user_email);
    }

    public function test_an_approval_from_a_recovery_mailbox_left_over_from_before_does_not_count(): void
    {
        // A link of the old kind (recovery slot, no administrator) still in flight during the update.
        $c = $this->challenge();
        $this->assertTrue(CoSign::requestApproval($c['token'], $c, false));
        $secret = bin2hex(random_bytes(16));
        $key = hash('sha256', $secret);
        $raw = get_transient('draco_cosign_' . $c['token']);
        $raw['mail']['keys'][] = $key;
        set_transient('draco_cosign_' . $c['token'], $raw, 300);
        set_transient('draco_cosign_ap_' . $key, ['token' => $c['token'], 'slot' => 2], 300);
        $this->assertSame('', CoSign::decide($secret, 'approve'));
        $this->assertFalse($this->acceptMail($c['token'], $c));
    }

    /** The administrator the link was sent to must prove it is them; having the mailbox is not enough. */
    public function test_the_approver_proves_who_they_are(): void
    {
        $m = new \ReflectionMethod(CoSign::class, 'approverConfirmed');
        $m->setAccessible(true);
        $confirm = function (array $post) use ($m): string {
            $_POST = $post;
            try {
                return (string) $m->invoke(null, $this->adminB, str_repeat('a', 64));
            } finally {
                $_POST = [];
            }
        };
        $pwd = 'Long-Pass-123!';
        $this->assertSame('bad', $confirm([]), 'the link alone');
        $this->assertSame('bad', $confirm(['approver_pwd' => 'wrong', 'approver_code' => $this->nextAppCode($this->adminB)]), 'a wrong password');
        $this->assertSame('bad', $confirm(['approver_pwd' => $pwd, 'pk_id' => 'x']), 'a passkey answer without its challenge');
        $this->assertSame('bad', $confirm(['approver_pwd' => $pwd]), 'their own password alone (ADR 0022, step 2)');
        $this->assertSame('bad', $confirm(['approver_pwd' => $pwd, 'approver_code' => '000000']), 'their password and a wrong code');
        $this->assertSame('ok', $confirm(['approver_pwd' => $pwd, 'approver_code' => $this->nextAppCode($this->adminB)]), 'their password and a backup code');
        wp_set_current_user($this->adminB->ID);
        $this->assertSame('bad', $confirm([]), 'being logged in as themselves is not enough');
        wp_set_current_user(0);
        if (function_exists('wp_is_application_passwords_available') && wp_is_application_passwords_available()) {
            [$app] = \WP_Application_Passwords::create_new_application_password($this->adminB->ID, ['name' => 'ci']);
            $this->assertSame('bad', $confirm(['approver_pwd' => $app, 'approver_code' => $this->nextAppCode($this->adminB)]), 'an application password');
        }
    }

    public function test_nobody_approves_their_own_sign_in(): void
    {
        // A recovery e-mail that is the account's own address is never a recipient.
        update_user_meta($this->adminA->ID, Recovery::META_LIST, ['r1@example.org', strtoupper($this->adminA->user_email)]);
        $emails = array_column(CoSign::recipients($this->adminA->ID), 'email');
        $this->assertNotContains(strtolower($this->adminA->user_email), $emails);

        $c = $this->challenge();
        $this->assertTrue(CoSign::requestApproval($c['token'], $c, false));
        $this->assertSame([], $this->mailsTo($this->adminA->user_email));
        $link = $this->linkSentTo($this->adminB->user_email);

        // The link forwarded to the person signing in, opened in their own logged-in browser.
        wp_set_current_user($this->adminA->ID);
        $this->assertSame('', CoSign::decide($link, 'approve'), 'logged in as the account that asks');
        wp_set_current_user(0);
        $this->assertSame('COSIGNER_EQUALS_PRIMARY', $this->fields('login:cosign_failure')['reason'] ?? '');
        $this->assertFalse($this->acceptMail($c['token'], $c), 'still not approved');
        $this->assertSame('approve', CoSign::decide($link, 'approve'), 'the real approver still can');
        $this->assertTrue($this->acceptMail($c['token'], $c));
        CoSign::clearSatisfied($this->adminA->ID);
    }

    public function test_an_administrator_who_lost_the_role_cannot_approve(): void
    {
        $c = $this->challenge();
        $this->assertTrue(CoSign::requestApproval($c['token'], $c, false));
        $link = $this->linkSentTo($this->adminB->user_email);
        $this->adminB->set_role('editor');
        $this->assertSame('', CoSign::decide($link, 'approve'), 'no longer an administrator');
        $this->adminB->set_role('administrator');
        $this->assertSame('approve', CoSign::decide($link, 'approve'));
        // Demoted between the click and the browser picking it up.
        $this->adminB->set_role('editor');
        $this->assertFalse($this->acceptMail($c['token'], $c));
        $this->assertFalse(CoSign::satisfiedFor($this->adminA->ID));
        $this->adminB->set_role('administrator');
    }

    public function test_unapproved_or_service_administrators_get_no_link(): void
    {
        $this->assertContains($this->adminB->ID, array_column(CoSign::recipients($this->adminA->ID), 'user'));
        wp_set_current_user($this->adminA->ID);
        AccountLock::enable($this->adminA);
        wp_set_current_user(0);
        $this->assertFalse(AccountLock::approved($this->adminB));
        $this->assertNotContains($this->adminB->ID, array_column(CoSign::recipients($this->adminA->ID), 'user'), 'account lock: not approved yet');
        delete_option(AccountLock::OPTION_ENABLED);
        $this->assertContains($this->adminB->ID, array_column(CoSign::recipients($this->adminA->ID), 'user'));
        $bEmail = $this->adminB->user_email;
        $service = static fn (bool $is, \WP_User $u): bool => $is || $u->user_email === $bEmail;
        add_filter('draco_insomnis_cosign_service_account', $service, 10, 2);
        $this->assertNotContains($this->adminB->ID, array_column(CoSign::recipients($this->adminA->ID), 'user'), 'service account');
        remove_filter('draco_insomnis_cosign_service_account', $service, 10);
    }

    public function test_a_failed_send_says_so_and_leaves_nothing_pending(): void
    {
        $this->recoveryMailboxes();
        $fail = static fn () => false;
        add_filter('pre_wp_mail', $fail, 10);
        try {
            $c = $this->challenge();
            $this->assertSame('failed', CoSign::requestApprovalResult($c['token'], $c, false));
        } finally {
            remove_filter('pre_wp_mail', $fail, 10);
        }
        $this->assertSame([], $this->mails);
        $f = $this->fields('login:cosign_mail');
        $this->assertSame('failed', $f['result'] ?? '');
        $this->assertFalse((bool) ($f['sent'] ?? true));
        $state = new \ReflectionMethod(CoSign::class, 'mailState');
        $state->setAccessible(true);
        $this->assertNull($state->invoke(null, $c['token']), 'the page does not wait for an e-mail that never left');
        $this->assertNotNull(CoSign::getChallenge($c['token']), 'the person can still try again or co-sign by hand');
        $this->assertSame('sent', CoSign::requestApprovalResult($c['token'], $c, false), 'once mail works again');
    }

    public function test_each_reason_has_its_own_message(): void
    {
        $m = new \ReflectionMethod(CoSign::class, 'mailError');
        $m->setAccessible(true);
        $texts = array_map(static fn (string $code): string => (string) $m->invoke(null, $code), ['none', 'limit', 'expired', 'failed']);
        $this->assertCount(4, array_unique($texts));
        $this->assertStringContainsString('DRACO_COSIGN_OFF', $texts[0], 'the way out when nobody can approve');
    }

    public function test_cosign_is_off_unless_the_site_turns_it_on(): void
    {
        delete_option(CoSign::OPTION_ENABLED);
        $this->assertFalse(CoSign::active(), 'two administrators do not switch it on');
        $this->assertSame($this->adminA, CoSign::afterPrimaryPassword($this->adminA, 'Long-Pass-123!'));
    }

    public function test_challenge_is_bound_to_primary_and_expires_from_lookup(): void
    {
        $token = CoSign::createChallenge($this->adminA);
        $row = CoSign::getChallenge($token);
        $this->assertNotNull($row);
        $this->assertSame($this->adminA->ID, $row['primary_user_id']);
        $this->assertNotSame('', $row['auth_id'] ?? '');
        CoSign::destroy($token);
        $this->assertNull(CoSign::getChallenge($token));
    }

    public function test_cosigner_must_be_different_user(): void
    {
        $c = $this->challenge();
        $this->assertSame('same', $this->verify($c['token'], $c, $this->adminA->user_login, 'Long-Pass-123!'));
        $this->assertSame('same', $this->verify($c['token'], $c, $this->adminA->user_email, 'wrong'));
        $this->assertSame('COSIGNER_EQUALS_PRIMARY', $this->fields('login:cosign_failure')['reason'] ?? '');
        $this->assertNoSession();
    }

    public function test_cosigner_must_be_admin(): void
    {
        $editor = $this->user('editor');
        $this->giveApp($editor);
        $c = $this->challenge();
        $this->assertSame('bad', $this->verify($c['token'], $c, $editor->user_login, 'Long-Pass-123!'));
        $this->assertSame('COSIGNER_NOT_ADMIN', $this->fields('login:cosign_failure')['reason'] ?? '');
        $this->assertNoSession();
    }

    public function test_cosigner_must_be_approved_when_lock_enabled(): void
    {
        wp_set_current_user($this->adminA->ID);
        AccountLock::enable($this->adminA);
        wp_set_current_user(0);
        $c = $this->challenge();
        $this->assertFalse(AccountLock::approved($this->adminB));
        $this->assertSame('bad', $this->verify($c['token'], $c, $this->adminB->user_login, 'Long-Pass-123!'));
        $this->assertSame('COSIGNER_NOT_APPROVED', $this->fields('login:cosign_failure')['reason'] ?? '');
        $this->assertNoSession();
        AccountLock::disable();
    }

    public function test_auth_id_links_cosign_mfa_session(): void
    {
        $c = $this->challenge();
        $authId = (string) $c['auth_id'];
        $this->assertSame('ok', $this->verify($c['token'], $c, $this->adminB->user_email, 'Long-Pass-123!'));
        $this->assertSame($authId, $this->fields('login:cosign_success')['auth_id'] ?? '');

        CoSign::auditEndpoint('login:mfa', $this->adminA, [
            'auth_id' => $authId,
            'user_id' => (int) $this->adminA->ID,
            'timestamp' => time(),
        ]);
        $this->assertSame($authId, $this->fields('login:mfa')['auth_id'] ?? '');

        CoSign::markMfaCompleted($this->adminA->ID, true);
        $this->assertSame($authId, $this->fields('login:session')['auth_id'] ?? '');
        $this->assertFalse(CoSign::satisfiedFor($this->adminA->ID), 'one-shot cleared');
    }

    public function test_auth_id_links_cosign_session_when_trusted(): void
    {
        $c = $this->challenge();
        $authId = (string) $c['auth_id'];
        $this->assertSame('ok', $this->verify($c['token'], $c, $this->adminB->user_email, 'Long-Pass-123!'));
        $this->assertSame($authId, $this->fields('login:cosign_success')['auth_id'] ?? '');

        CoSign::markMfaCompleted($this->adminA->ID, true);
        $this->assertSame($authId, $this->fields('login:session')['auth_id'] ?? '');
        $this->assertSame([], Store::recentWhere('login:mfa'));
    }

    public function test_session_event_contains_same_auth_id(): void
    {
        $c = $this->challenge();
        $authId = (string) $c['auth_id'];
        $this->assertSame('ok', $this->verify($c['token'], $c, $this->adminB->user_login, 'Long-Pass-123!'));
        CoSign::markMfaCompleted($this->adminA->ID, false);
        $success = $this->fields('login:cosign_success');
        $session = $this->fields('login:session');
        $this->assertSame($authId, (string) ($success['auth_id'] ?? ''));
        $this->assertSame($authId, (string) ($session['auth_id'] ?? ''));
        $this->assertSame((int) $this->adminA->ID, (int) ($session['user_id'] ?? $session['primary_user_id'] ?? 0));
    }

    public function test_service_account_cannot_cosign(): void
    {
        $c = $this->challenge();
        add_filter('draco_insomnis_cosign_service_account', '__return_true');
        $this->assertSame('bad', $this->verify($c['token'], $c, $this->adminB->user_login, 'Long-Pass-123!'));
        remove_filter('draco_insomnis_cosign_service_account', '__return_true');
        $this->assertFalse(CoSign::satisfiedFor($this->adminA->ID));
        $fields = $this->fields('login:cosign_failure');
        $this->assertSame('COSIGNER_SERVICE_ACCOUNT', $fields['reason'] ?? '');
        $this->assertSame($c['auth_id'], $fields['auth_id'] ?? '');
        $this->assertNoSession();
    }

    public function test_trusted_device_skips_only_mfa(): void
    {
        // Trust Device ≠ Trusted Login: Cosign never consults TrustedDevice.
        // MFA registers its filter only when it is on (setUp switches it off).
        update_option(Mfa::OPTION_ENABLED, 'yes');
        Mfa::boot();
        $this->assertSame(CoSign::PRIORITY, has_filter('authenticate', [CoSign::class, 'atAuthenticate']));
        $this->assertSame(Mfa::PRIORITY, has_filter('authenticate', [Mfa::class, 'atAuthenticate']));
        // The gate that demands CoSign (afterPrimaryPassword) never looks at trusted devices; they are
        // only consulted after CoSign succeeded, to decide whether the MFA code is still needed.
        $m = new \ReflectionMethod(CoSign::class, 'afterPrimaryPassword');
        $lines = file((string) $m->getFileName());
        $gate = implode('', array_slice($lines, $m->getStartLine() - 1, $m->getEndLine() - $m->getStartLine() + 1));
        $this->assertStringNotContainsString('TrustedDevice', $gate);

        update_option(Mfa::OPTION_ENABLED, 'yes');
        update_option(Mfa::OPTION_TRUST, 'yes');
        TrustedDevice::issue($this->adminA->ID);
        $this->assertTrue(TrustedDevice::isValid($this->adminA->ID));
        $this->assertTrue(CoSign::requiredFor($this->adminA));
        $this->assertFalse(CoSign::satisfiedFor($this->adminA->ID), 'trust alone does not satisfy Cosign');
        $this->assertNoSession();
    }

    public function test_cosign_failure_preserves_auth_id(): void
    {
        $editor = $this->user('editor');
        $this->giveApp($editor);
        $c = $this->challenge();
        $authId = (string) $c['auth_id'];
        $this->assertNotSame('', $authId);
        $this->assertSame('bad', $this->verify($c['token'], $c, $editor->user_login, 'Long-Pass-123!'));
        $fields = $this->fields('login:cosign_failure');
        $this->assertSame('COSIGNER_NOT_ADMIN', $fields['reason'] ?? '');
        $this->assertSame($authId, $fields['auth_id'] ?? '');
        $this->assertFalse(CoSign::satisfiedFor($this->adminA->ID));
        $this->assertNoSession();
    }

    public function test_cosign_timeout_has_no_session(): void
    {
        $token = CoSign::createChallenge($this->adminA);
        $row = CoSign::getChallenge($token);
        $this->assertNotNull($row);
        $authId = (string) $row['auth_id'];
        set_transient('draco_cosign_' . $token, [
            'primary_user_id' => (int) $this->adminA->ID,
            'auth_id' => $authId,
            'created_at' => time() - CoSign::TTL - 10,
            'ip' => (string) $row['ip'],
            'ua_hash' => (string) $row['ua_hash'],
        ], CoSign::TTL);
        $this->assertNull(CoSign::getChallenge($token));
        $fields = $this->fields('login:cosign_failure');
        $this->assertSame('COSIGN_TIMEOUT', $fields['reason'] ?? '');
        $this->assertSame($authId, $fields['auth_id'] ?? '');
        $this->assertNoSession();
    }

    public function test_mfa_failure_rolls_back_session(): void
    {
        $c = $this->challenge();
        $this->assertSame('ok', $this->verify($c['token'], $c, $this->adminB->user_login, 'Long-Pass-123!'));
        $this->assertTrue(CoSign::satisfiedFor($this->adminA->ID));

        $code = Challenge::newCode();
        $challenge = Challenge::create((int) $this->adminA->ID, $code, (string) $c['auth_id']);
        $this->assertSame('wrong', Challenge::check($challenge['id'], '000000'));
        $this->assertNotNull(Challenge::get($challenge['id']));
        $this->assertNoSession();
        $this->assertTrue(CoSign::satisfiedFor($this->adminA->ID), 'ok_ kept until MFA locked or finished');

        CoSign::clearSatisfied($this->adminA->ID);
        Challenge::forgetUser((int) $this->adminA->ID);
        $this->assertFalse(CoSign::satisfiedFor($this->adminA->ID));
        $this->assertNull(Challenge::get($challenge['id']));
        $this->assertNoSession();
    }

    /** The account's password plus the co-signature fields of the login screen, in one request. */
    private function inlineLogin(array $post): \WP_User|\WP_Error
    {
        $_SERVER['REQUEST_METHOD'] = 'POST';
        $_POST = $post;
        try {
            $m = new \ReflectionMethod(CoSign::class, 'afterPrimaryPassword');

            return $m->invoke(null, $this->adminA, 'Long-Pass-123!');
        } finally {
            $_POST = [];
            $_SERVER['REQUEST_METHOD'] = 'GET';
        }
    }

    public function test_login_screen_cosigns_directly_in_the_same_request(): void
    {
        $result = $this->inlineLogin(['draco_cosign_log' => $this->adminB->user_login, 'draco_cosign_pwd' => 'Long-Pass-123!', 'draco_cosign_code' => $this->nextAppCode($this->adminB)]);
        $this->assertInstanceOf(\WP_User::class, $result);
        $this->assertSame($this->adminA->ID, $result->ID);
        $this->assertTrue(CoSign::satisfiedFor($this->adminA->ID));
        $this->assertSame((string) $this->adminB->ID, (string) ($this->fields('login:cosign_success')['cosigner_user_id'] ?? ''));
        $this->assertNoSession();
    }

    public function test_login_screen_says_when_the_cosigner_is_the_same_account(): void
    {
        $result = $this->inlineLogin(['draco_cosign_log' => $this->adminA->user_email, 'draco_cosign_pwd' => 'Long-Pass-123!']);
        $this->assertInstanceOf(\WP_Error::class, $result);
        $this->assertSame('draco_cosign_same', $result->get_error_code());
        $this->assertFalse(CoSign::satisfiedFor($this->adminA->ID));
        $this->assertSame('COSIGNER_EQUALS_PRIMARY', $this->fields('login:cosign_failure')['reason'] ?? '');
        $this->assertNoSession();
    }

    public function test_login_screen_rejects_a_wrong_cosigner_password(): void
    {
        $result = $this->inlineLogin(['draco_cosign_log' => $this->adminB->user_login, 'draco_cosign_pwd' => 'wrong-password']);
        $this->assertInstanceOf(\WP_Error::class, $result);
        $this->assertSame('draco_cosign_fail', $result->get_error_code());
        $this->assertFalse(CoSign::satisfiedFor($this->adminA->ID));
        $this->assertSame('COSIGNER_INVALID_PASSWORD', $this->fields('login:cosign_failure')['reason'] ?? '');
        $this->assertNoSession();
    }

    public function test_login_screen_shows_direct_and_remote_cosignature(): void
    {
        ob_start();
        CoSign::loginFields();
        $html = (string) ob_get_clean();
        $this->assertStringContainsString('name="draco_cosign_log"', $html);
        $this->assertStringContainsString('name="draco_cosign_pwd"', $html);
        $this->assertStringContainsString('name="draco_cosign_do" value="mail"', $html);
        // Enter still logs in: the first submit button of the block is the login one.
        $this->assertLessThan(strpos($html, 'draco_cosign_do'), strpos($html, 'name="wp-submit"'));
        add_filter('draco_insomnis_cosign_on_login_form', '__return_false');
        ob_start();
        CoSign::loginFields();
        $this->assertSame('', (string) ob_get_clean());
        remove_filter('draco_insomnis_cosign_on_login_form', '__return_false');
    }

    public function test_a_finished_step_offers_log_in_again_and_the_site(): void
    {
        $html = CoSign::exitLinks(true);
        $this->assertStringContainsString('button-primary" href="' . esc_url(wp_login_url()) . '"', $html);
        $this->assertStringContainsString('href="' . esc_url(home_url('/')) . '"', $html);
        $this->assertStringNotContainsString('backtoblog', $html);
        $this->assertStringContainsString('button-secondary" href="' . esc_url(wp_login_url()) . '"', CoSign::exitLinks(false));
    }

    public function test_the_approval_page_is_one_panel_that_names_the_passkey_account(): void
    {
        update_user_meta($this->adminB->ID, \DracoInsomnis\Login\Passkeys::META, [['id' => 'YWJj', 'key' => 'YWJj', 'alg' => -7, 'count' => 0, 'name' => 'x', 'created' => time() - 2 * DAY_IN_SECONDS, 'used' => 0, 'uv' => true, 'be' => false, 'bs' => false, 'aaguid' => '']]);
        $form = new \ReflectionMethod(CoSign::class, 'approveForm');
        $panel = new \ReflectionMethod(CoSign::class, 'panel');
        ob_start();
        $form->invoke(null, str_repeat('a', 32), ['key' => 'k', 'primary' => $this->adminA, 'mail' => ['ip' => '192.0.2.1', 'ua' => 'UA', 'sent_at' => time()]], $this->adminB);
        $html = $panel->invoke(null, (string) ob_get_clean());
        // The id login skins style as the panel appears once, and holds everything.
        $this->assertSame(1, substr_count($html, 'id="loginform"'));
        $this->assertStringEndsWith('</div>', $html);
        $this->assertStringContainsString('<strong>' . esc_html($this->adminB->user_login) . '</strong>', $html);
        $this->assertLessThan(strpos($html, 'data-draco-passkey="get"'), strpos($html, 'class="draco-login-account"'));
    }

    public function test_a_finished_approval_can_close_its_window(): void
    {
        $html = (new \ReflectionMethod(CoSign::class, 'closeButton'))->invoke(null);
        $this->assertStringContainsString('window.close()', $html);
        $this->assertMatchesRegularExpression('/id="draco-close-msg"[^>]* hidden>/', $html);
    }

    public function test_wrong_password_does_not_satisfy(): void
    {
        $c = $this->challenge();
        $this->assertSame('bad', $this->verify($c['token'], $c, $this->adminB->user_login, 'wrong-password'));
        $this->assertFalse(CoSign::satisfiedFor($this->adminA->ID));
        $this->assertSame('COSIGNER_INVALID_PASSWORD', $this->fields('login:cosign_failure')['reason'] ?? '');
        $this->assertSame($c['auth_id'], $this->fields('login:cosign_failure')['auth_id'] ?? '');
        $this->assertNoSession();
    }

    public function test_login_requires_cosign_when_enabled_without_creating_session(): void
    {
        $result = wp_authenticate($this->adminA->user_login, 'not-the-password');
        $this->assertInstanceOf(\WP_Error::class, $result);
        $this->assertFalse(CoSign::satisfiedFor($this->adminA->ID));
        $this->assertNoSession();
    }

    public function test_filter_priority_order(): void
    {
        // MFA registers its filter only when it is on (setUp switches it off).
        update_option(Mfa::OPTION_ENABLED, 'yes');
        Mfa::boot();
        $this->assertSame(CoSign::PRIORITY, has_filter('authenticate', [CoSign::class, 'atAuthenticate']));
        $this->assertSame(Mfa::PRIORITY, has_filter('authenticate', [Mfa::class, 'atAuthenticate']));
    }

    public function test_both_steps_run_after_every_other_authenticate_filter(): void
    {
        update_option(Mfa::OPTION_ENABLED, 'yes');
        Mfa::boot();
        $this->assertLessThan(Mfa::PRIORITY, CoSign::PRIORITY, 'co-signature before the e-mail code');
        $this->assertGreaterThan(30, CoSign::PRIORITY, 'after WordPress core and lockout plugins');
        $this->assertFalse(has_filter('wp_authenticate_user', [CoSign::class, 'afterPrimaryPassword']));
        $this->assertFalse(has_filter('wp_authenticate_user', [Mfa::class, 'afterPassword']));
        // An error from an earlier filter (a lockout plugin, Draco's own firewall) is passed on untouched.
        $error = new \WP_Error('locked', 'locked');
        $this->assertSame($error, CoSign::atAuthenticate($error, $this->adminA->user_login, 'Long-Pass-123!'));
        $this->assertSame($error, Mfa::atAuthenticate($error, $this->adminA->user_login, 'Long-Pass-123!'));
        $this->assertNull(CoSign::atAuthenticate(null, '', ''));
    }

    public function test_a_cosignature_belongs_to_one_login_attempt_not_to_the_account(): void
    {
        $c = $this->challenge();
        $this->assertSame('ok', $this->verify($c['token'], $c, $this->adminB->user_login, 'Long-Pass-123!'));
        $this->assertTrue(CoSign::satisfiedFor($this->adminA->ID), 'the browser that was co-signed');
        $grant = new \ReflectionProperty(CoSign::class, 'grant');
        $grant->setAccessible(true);
        $own = (string) $grant->getValue();
        $this->assertMatchesRegularExpression('/^[a-f0-9]{32}$/', $own);

        // Another login of the same account, with the right password, from another browser.
        $grant->setValue(null, '');
        unset($_COOKIE['draco_cosign_grant']);
        $this->assertFalse(CoSign::satisfiedFor($this->adminA->ID), 'no grant, no co-signature');
        $this->assertSame('', CoSign::authIdFor($this->adminA->ID));
        $_COOKIE['draco_cosign_grant'] = str_repeat('a', 32);
        $this->assertFalse(CoSign::satisfiedFor($this->adminA->ID), 'a guessed grant does not count');
        CoSign::markMfaCompleted($this->adminA->ID, true);
        $this->assertSame([], Store::recentWhere('login:session'), 'no session event for the other browser');

        // The same grant from another address does not count either.
        $_COOKIE['draco_cosign_grant'] = $own;
        $this->assertTrue(CoSign::satisfiedFor($this->adminA->ID), 'the cookie of the co-signed browser');
        $ip = $_SERVER['REMOTE_ADDR'] ?? null;
        $_SERVER['REMOTE_ADDR'] = '203.0.113.99';
        $this->assertFalse(CoSign::satisfiedFor($this->adminA->ID), 'grant copied to another address');
        if ($ip === null) {
            unset($_SERVER['REMOTE_ADDR']);
        } else {
            $_SERVER['REMOTE_ADDR'] = $ip;
        }
        unset($_COOKIE['draco_cosign_grant']);
        CoSign::clearSatisfied($this->adminA->ID);
    }
}
