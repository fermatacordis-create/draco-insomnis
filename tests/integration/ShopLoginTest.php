<?php
declare(strict_types=1);

namespace Tests\Integration;

use DracoInsomnis\Login\Mfa;
use DracoInsomnis\Login\PasskeyLogin;
use DracoInsomnis\Login\Passkeys;
use DracoInsomnis\Login\ShopLogin;

/** Passkeys for shop customers: the button under WooCommerce's login form and the invitation. */
final class ShopLoginTest extends TestCase
{
    private function out(callable $f): string
    {
        ob_start();
        $f();

        return (string) ob_get_clean();
    }

    public function test_the_button_goes_through_the_passwordless_login(): void
    {
        update_option('draco_mfa_enabled', 'yes');
        $cid = str_repeat('ef', 16);
        $_COOKIE['draco_pkl'] = $cid;
        $html = $this->out([ShopLogin::class, 'render']);
        $this->assertStringContainsString('action="' . esc_url(wp_login_url()) . '"', $html);
        $this->assertStringContainsString('name="draco_pk_login"', $html);
        $this->assertStringContainsString('name="redirect_to"', $html);
        $this->assertStringContainsString('data-draco-passkey="get"', $html);
        $this->assertStringContainsString('Log in with a passkey', $html);
        $this->assertNotSame('', Passkeys::takeChallenge('login_' . $cid), 'the challenge PasskeyLogin::authenticate takes');
        preg_match('/name="draco_pk_login" value="([^"]+)"/', $html, $m);
        $this->assertSame(1, wp_verify_nonce($m[1] ?? '', PasskeyLogin::NONCE));
    }

    public function test_no_button_without_the_cookie_or_when_logged_in(): void
    {
        update_option('draco_mfa_enabled', 'yes');
        unset($_COOKIE['draco_pkl']);
        $this->assertSame('', $this->out([ShopLogin::class, 'render']));
        $_COOKIE['draco_pkl'] = str_repeat('ef', 16);
        wp_set_current_user($this->user('subscriber')->ID);
        $this->assertSame('', $this->out([ShopLogin::class, 'render']));
    }

    public function test_the_invitation(): void
    {
        update_option('draco_mfa_enabled', 'yes');
        $customer = $this->user('subscriber');
        wp_set_current_user($customer->ID);
        $html = $this->out([ShopLogin::class, 'invite']);
        $this->assertStringContainsString('Log in faster next time', $html);
        $this->assertStringContainsString('page=draco-passkeys', $html);
        update_user_meta($customer->ID, Passkeys::META, [['id' => 'x', 'key' => 'y']]);
        $this->assertSame('', $this->out([ShopLogin::class, 'invite']), 'not once they have one');
        delete_user_meta($customer->ID, Passkeys::META);
        update_option(Mfa::OPTION_OPTIONAL, 'no');
        $this->assertSame('', $this->out([ShopLogin::class, 'invite']), 'not when the site switched the offer off');
        wp_set_current_user(0);
        $this->assertSame('', $this->out([ShopLogin::class, 'invite']));
    }
}
