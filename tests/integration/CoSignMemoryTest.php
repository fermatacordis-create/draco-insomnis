<?php

declare(strict_types=1);

namespace Tests\Integration;

use DracoInsomnis\Core\WebAuthn;
use DracoInsomnis\Login\AccountLock;
use DracoInsomnis\Login\CoSign;
use DracoInsomnis\Login\CoSignMemory;
use DracoInsomnis\Login\Mfa;
use DracoInsomnis\Login\PasskeyLogin;
use DracoInsomnis\Login\Passkeys;
use DracoInsomnis\Login\Recovery;
use DracoInsomnis\Login\TrustedDevice;
use DracoInsomnis\Shield\Store;
use Tests\Unit\FakeAuthenticator;

require_once __DIR__ . '/../unit/FakeAuthenticator.php';

/** docs/adr/0020: the passkey goes straight to the co-signature, and that one can be asked once a week. */
final class CoSignMemoryTest extends TestCase
{
    private const PASS = 'Long-Pass-123!';
    private \WP_User $a;
    private \WP_User $b;

    protected function setUp(): void
    {
        parent::setUp();
        $this->a = $this->user('administrator');
        $this->b = $this->user('administrator');
        $this->giveApp($this->b);
        update_option(Mfa::OPTION_ENABLED, 'yes');
        update_option(CoSign::OPTION_ENABLED, 'yes');
        update_option(CoSignMemory::OPTION, 'yes');
        (new \ReflectionProperty(PasskeyLogin::class, 'proven'))->setValue(null, 0);
        (new \ReflectionProperty(CoSign::class, 'grant'))->setValue(null, '');
        CoSign::boot();
        Mfa::boot();
        PasskeyLogin::boot();
        // Draco redirects and exits: stop there instead, with the address.
        add_filter('wp_redirect', static function (string $to): string {
            throw new \RuntimeException($to);
        });
    }

    private function cosign(string $token): void
    {
        $row = CoSign::getChallenge($token);
        $this->assertNotNull($row);
        $this->assertSame('ok', (new \ReflectionMethod(CoSign::class, 'verify'))->invoke(null, $token, $row, $this->b->user_login, self::PASS, $this->nextAppCode($this->b)));
    }

    /** A whole co-signed login of admin A: the browser is remembered. */
    private function cosignedLogin(): void
    {
        $this->cosign(CoSign::createChallenge($this->a));
        CoSign::markMfaCompleted($this->a->ID, true);
    }

    private function password(): string
    {
        try {
            $r = wp_authenticate($this->a->user_login, self::PASS);

            return $r instanceof \WP_User ? 'in' : $r->get_error_code();
        } catch (\RuntimeException $e) {
            return $e->getMessage();
        }
    }

    private function passkeyOf(\WP_User $user): FakeAuthenticator
    {
        $k = new FakeAuthenticator();
        $ch = WebAuthn::challenge();
        [$client, $att] = $k->create($ch, WebAuthn::originOf(home_url()), (string) wp_parse_url(home_url(), PHP_URL_HOST), 0x05);
        $this->assertSame('ok', Passkeys::add($user->ID, Passkeys::webauthn()->register($client, $att, $ch), 'Key'));
        $k->handle = Passkeys::handle($user->ID);

        return $k;
    }

    /** @param array<string, string> $post */
    private function passkey(FakeAuthenticator $k, array $post = []): string
    {
        $cid = str_repeat('ab', 16);
        $_COOKIE['draco_pkl'] = $cid;
        [$client, $auth, $sig] = $k->get(Passkeys::newChallenge('login_' . $cid), WebAuthn::originOf(home_url()), (string) wp_parse_url(home_url(), PHP_URL_HOST), 0x05);
        $_POST = $post + ['draco_pk_login' => wp_create_nonce('draco_pk_login'), 'pk_id' => $k->idB64(), 'pk_client' => WebAuthn::b64u($client),
            'pk_auth' => WebAuthn::b64u($auth), 'pk_sig' => WebAuthn::b64u($sig), 'pk_handle' => (string) $k->handle];
        $_SERVER['REQUEST_METHOD'] = 'POST';
        try {
            $r = wp_authenticate('', '');

            return $r instanceof \WP_User ? 'in:' . $r->ID : $r->get_error_code();
        } catch (\RuntimeException $e) {
            return $e->getMessage();
        } finally {
            $_POST = [];
            $_SERVER['REQUEST_METHOD'] = 'GET';
        }
    }

    private function lastChallenge(): string
    {
        global $wpdb;
        foreach ($wpdb->get_col("SELECT option_name FROM {$wpdb->options} WHERE option_name LIKE '\\_transient\\_draco\\_cosign\\_%'") as $n) {
            if (preg_match('/^_transient_draco_cosign_([a-f0-9]{32})$/', (string) $n, $m) === 1) {
                return $m[1];
            }
        }
        $this->fail('no pending co-signature');
    }

    public function test_a_passkey_goes_straight_to_the_cosignature_and_then_in(): void
    {
        $k = $this->passkeyOf($this->a);
        $to = $this->passkey($k);
        $this->assertStringContainsString('action=draco_cosign', $to, 'no password, no refusal');
        $this->assertFalse(is_user_logged_in());

        $token = $this->lastChallenge();
        $row = CoSign::getChallenge($token);
        $this->cosign($token);
        try {
            (new \ReflectionMethod(CoSign::class, 'proceed'))->invoke(null, $token, $row, false);
            $this->fail('no redirect');
        } catch (\RuntimeException $e) {
            $this->assertStringNotContainsString(Mfa::ACTION, $e->getMessage(), 'the passkey is not asked for twice');
        }
        $this->assertSame($this->a->ID, get_current_user_id());
        $this->assertCount(1, Store::recentWhere('login:session'));

        wp_set_current_user(0);
        $this->assertSame('in:' . $this->a->ID, $this->passkey($k), 'for the rest of the week, the passkey alone');
        $this->assertNotEmpty(Store::recentWhere('login:cosign_remembered'));
    }

    public function test_a_passkey_with_the_cosigner_on_the_same_screen(): void
    {
        $k = $this->passkeyOf($this->a);
        $this->assertSame('draco_cosign_fail', $this->passkey($k, ['draco_cosign_log' => $this->b->user_login, 'draco_cosign_pwd' => 'nope']));
        $this->assertSame('in:' . $this->a->ID, $this->passkey($k, ['draco_cosign_log' => $this->b->user_login, 'draco_cosign_pwd' => self::PASS, 'draco_cosign_code' => $this->nextAppCode($this->b)]));
        $this->assertFalse(CoSign::satisfiedFor($this->a->ID), 'the co-signature is spent');
        $this->assertTrue(CoSignMemory::valid($this->a));
    }

    public function test_a_password_cosignature_never_skips_the_second_step(): void
    {
        $token = CoSign::createChallenge($this->a);
        $row = CoSign::getChallenge($token);
        $this->cosign($token);
        $this->expectExceptionMessageMatches('/' . Mfa::ACTION . '/');
        (new \ReflectionMethod(CoSign::class, 'proceed'))->invoke(null, $token, $row, false);
    }

    public function test_the_passkey_proof_is_only_for_that_request_and_account(): void
    {
        $k = $this->passkeyOf($this->a);
        $this->passkey($k);
        $this->assertTrue(PasskeyLogin::proven($this->a->ID));
        $this->assertFalse(PasskeyLogin::proven($this->b->ID));
        PasskeyLogin::authenticate(null, '', '');
        $this->assertFalse(PasskeyLogin::proven($this->a->ID));
    }

    public function test_without_the_cosign_step_a_passkey_is_refused(): void
    {
        $k = $this->passkeyOf($this->a);
        remove_filter('authenticate', [CoSign::class, 'atAuthenticate'], CoSign::PRIORITY);
        $this->assertSame('draco_passkey', $this->passkey($k));
    }

    public function test_off_by_default_every_login_is_cosigned(): void
    {
        delete_option(CoSignMemory::OPTION);
        $this->cosignedLogin();
        $this->assertSame('', get_user_meta($this->a->ID, CoSignMemory::META, true));
        $this->assertStringContainsString('action=draco_cosign', $this->password());
    }

    public function test_remembered_the_password_still_needs_the_second_step(): void
    {
        $this->assertStringContainsString('action=draco_cosign', $this->password());
        $this->cosignedLogin();
        TrustedDevice::issue($this->a->ID);
        $this->assertStringContainsString('action=' . Mfa::ACTION, $this->password(), 'even on a trusted device');
    }

    public function test_unfinished_logins_are_not_remembered(): void
    {
        $this->cosign(CoSign::createChallenge($this->a));
        $this->assertFalse(CoSignMemory::valid($this->a));
        CoSign::clearSatisfied($this->a->ID);
        CoSign::markMfaCompleted($this->a->ID, true);
        $this->assertFalse(CoSignMemory::valid($this->a));
    }

    public function test_it_belongs_to_one_browser_and_one_account(): void
    {
        $this->cosignedLogin();
        $this->assertTrue(CoSignMemory::valid($this->a));
        $this->assertFalse(CoSignMemory::valid($this->b));
        $_COOKIE = [];
        $this->assertFalse(CoSignMemory::valid($this->a), 'another browser');
    }

    public function test_it_ends_after_seven_days_and_does_not_renew_itself(): void
    {
        $this->cosignedLogin();
        $rows = get_user_meta($this->a->ID, CoSignMemory::META, true);
        $this->assertEqualsWithDelta(time() + 7 * DAY_IN_SECONDS, $rows[0]['expires_at'], 5);
        $this->password();
        $this->assertSame($rows, get_user_meta($this->a->ID, CoSignMemory::META, true), 'using it does not extend it');
        $rows[0]['expires_at'] = time() - 1;
        update_user_meta($this->a->ID, CoSignMemory::META, $rows);
        $this->assertFalse(CoSignMemory::valid($this->a));
    }

    public function test_a_new_password_or_email_ends_it(): void
    {
        $this->cosignedLogin();
        wp_update_user(['ID' => $this->a->ID, 'user_email' => 'new-' . $this->a->user_email]);
        $this->assertFalse(CoSignMemory::valid(get_userdata($this->a->ID)));
        $this->cosignedLogin();
        $this->assertTrue(CoSignMemory::valid(get_userdata($this->a->ID)));
        wp_set_password('Another-Pass-456!', $this->a->ID);
        $this->assertFalse(CoSignMemory::valid(get_userdata($this->a->ID)));
    }

    public function test_it_ends_when_the_approver_stops_being_one(): void
    {
        $this->cosignedLogin();
        update_option(AccountLock::OPTION_ENABLED, 'yes');
        $this->assertFalse(CoSignMemory::valid($this->a), 'the lock does not know the co-signer');
        update_option(AccountLock::OPTION_ENABLED, 'no');
        $this->assertTrue(CoSignMemory::valid($this->a));
        $this->b->set_role('editor');
        $this->assertFalse(CoSignMemory::valid($this->a));
    }

    public function test_an_approval_by_email_is_remembered_and_says_so(): void
    {
        $token = CoSign::createChallenge($this->a);
        $row = CoSign::getChallenge($token);
        $this->assertTrue(CoSign::requestApproval($token, $row, false));
        $mail = $this->mailsTo($this->b->user_email)[0]['message'];
        $this->assertStringContainsString('does not need another approval for 7 days', $mail);
        preg_match('/[?&;]t=([a-f0-9]{32})/', html_entity_decode($mail), $m);
        $this->assertSame('approve', CoSign::decide($m[1], 'approve'));
        $this->assertTrue((new \ReflectionMethod(CoSign::class, 'acceptMailApproval'))->invoke(null, $token, $row));
        CoSign::markMfaCompleted($this->a->ID, true);
        $this->assertTrue(CoSignMemory::valid($this->a));
        $this->b->set_role('editor');
        $this->assertFalse(CoSignMemory::valid($this->a), 'the administrator who approved no longer is one');
        $this->b->set_role('administrator');
    }

    public function test_a_week_approved_from_a_recovery_mailbox_no_longer_counts(): void
    {
        // Remembered before ADR 0022 from recovery e-mail 2 (approver 0): not another person's approval.
        $m = new \ReflectionMethod(CoSignMemory::class, 'approverStands');
        $m->setAccessible(true);
        update_user_meta($this->a->ID, Recovery::META_LIST, ['r1@example.org', 'r2@example.org']);
        $this->assertFalse((bool) $m->invoke(null, $this->a, 0));
        $this->assertTrue((bool) $m->invoke(null, $this->a, $this->b->ID));
    }

    public function test_switching_it_off_forgets_every_device(): void
    {
        $this->cosignedLogin();
        CoSignMemory::forgetAll();
        $this->assertFalse(CoSignMemory::valid($this->a));
        $this->cosignedLogin();
        update_option(Mfa::OPTION_ENABLED, 'no');
        $this->assertFalse(CoSignMemory::valid($this->a), 'without the second step the password would be enough');
    }
}
