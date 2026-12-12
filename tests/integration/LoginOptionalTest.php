<?php
declare(strict_types=1);

namespace Tests\Integration;

use DracoInsomnis\Login\AccountCard;
use DracoInsomnis\Login\AppFactor;
use DracoInsomnis\Login\AppScreen;
use DracoInsomnis\Login\Mfa;
use DracoInsomnis\Login\PasskeyScreen;
use DracoInsomnis\Login\Totp;

/** The second step chosen by the person: customers and subscribers turn on a passkey or the login app. */
final class LoginOptionalTest extends TestCase
{
    private function appOn(\WP_User $user): void
    {
        $secret = AppFactor::begin($user->ID);
        $codes = [];
        $this->assertSame('on', AppFactor::confirm($user->ID, Totp::code((string) Totp::base32Decode($secret), time() - 30), $codes));
    }

    private function card(\WP_User $user): string
    {
        wp_set_current_user($user->ID);
        ob_start();
        AccountCard::render();

        return (string) ob_get_clean();
    }

    public function test_on_by_default_it_only_offers(): void
    {
        update_option('draco_mfa_enabled', 'yes');
        $customer = $this->user('subscriber');
        $this->assertTrue(Mfa::optional(), 'everyone may add a passkey unless the site switches it off');
        $this->assertTrue(Mfa::canEnrol($customer));
        $this->assertFalse(Mfa::appliesTo($customer), 'offered, never imposed');
        $this->assertSame($customer, Mfa::afterPassword($customer, 'Long-Pass-123!'));
    }

    public function test_switched_off_it_changes_nothing(): void
    {
        update_option('draco_mfa_enabled', 'yes');
        update_option(Mfa::OPTION_OPTIONAL, 'no');
        $customer = $this->user('subscriber');
        $this->assertFalse(Mfa::optional());
        $this->assertFalse(Mfa::canEnrol($customer));
        $this->assertFalse(Mfa::appliesTo($customer));
        $this->assertSame($customer, Mfa::afterPassword($customer, 'Long-Pass-123!'));
        $this->assertSame('', $this->card($customer));
    }

    public function test_once_someone_chooses_the_app_their_login_asks_for_it(): void
    {
        update_option('draco_mfa_enabled', 'yes');
        update_option(Mfa::OPTION_OPTIONAL, 'yes');
        $customer = $this->user('subscriber');
        $this->assertTrue(Mfa::canEnrol($customer));
        $this->assertFalse(Mfa::appliesTo($customer), 'may, but has not chosen yet');
        $this->assertSame($customer, Mfa::afterPassword($customer, 'Long-Pass-123!'));
        $this->appOn($customer);
        $this->assertTrue(Mfa::chosenBy($customer));
        $this->assertTrue(Mfa::appliesTo($customer));
        add_filter('wp_doing_ajax', '__return_true');
        $result = Mfa::afterPassword($customer, 'Long-Pass-123!');
        $this->assertInstanceOf(\WP_Error::class, $result);
        $this->assertSame('draco_mfa_page', $result->get_error_code());
        AppFactor::disable($customer->ID);
        $this->assertFalse(Mfa::appliesTo($customer), 'switched off: the password alone again');
    }

    public function test_switching_the_option_off_stops_asking_those_who_chose(): void
    {
        update_option('draco_mfa_enabled', 'yes');
        update_option(Mfa::OPTION_OPTIONAL, 'yes');
        $customer = $this->user('subscriber');
        $this->appOn($customer);
        update_option(Mfa::OPTION_OPTIONAL, 'no');
        $this->assertFalse(Mfa::appliesTo($customer));
        $this->assertTrue(Mfa::appliesTo($this->user('administrator')), 'administrators are still required');
    }

    public function test_woocommerce_lets_them_into_the_two_screens_only(): void
    {
        update_option('draco_mfa_enabled', 'yes');
        update_option(Mfa::OPTION_OPTIONAL, 'no');
        $customer = $this->user('subscriber');
        wp_set_current_user($customer->ID);
        $_GET['page'] = PasskeyScreen::SLUG;
        $this->assertTrue(AccountCard::letIn(true), 'not while the option is off');
        update_option(Mfa::OPTION_OPTIONAL, 'yes');
        $this->assertFalse(AccountCard::letIn(true));
        $_GET['page'] = AppScreen::SLUG;
        $this->assertFalse(AccountCard::letIn(true));
        $_GET['page'] = 'draco-insomnis-login';
        $this->assertTrue(AccountCard::letIn(true), 'any other page stays closed');
        $_GET['page'] = PasskeyScreen::SLUG;
        $this->assertFalse(AccountCard::letIn(false), 'WooCommerce\'s own "let in" is kept');
    }

    public function test_the_card_and_the_screen(): void
    {
        update_option('draco_mfa_enabled', 'yes');
        update_option(Mfa::OPTION_OPTIONAL, 'yes');
        $customer = $this->user('subscriber');
        $html = $this->card($customer);
        $this->assertStringContainsString('Optional:', $html);
        $this->assertStringContainsString('page=' . AppScreen::SLUG, $html);
        $this->assertStringContainsString('Set up the login app', $html);
        $this->appOn($customer);
        $html = $this->card($customer);
        $this->assertStringContainsString('Login app: on', $html);
        $this->assertStringContainsString('Manage the login app', $html);
        $_GET['page'] = AppScreen::SLUG;
        ob_start();
        AppScreen::render();
        $screen = (string) ob_get_clean();
        $this->assertStringNotContainsString('nothing to set up here', $screen);
    }
}
