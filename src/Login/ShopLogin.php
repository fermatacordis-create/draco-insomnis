<?php

declare(strict_types=1);

namespace DracoInsomnis\Login;

defined('ABSPATH') || exit;

/**
 * Passkeys for the shop's customers (docs/adr/0009). WooCommerce's My account has its own login form,
 * which never shows «Log in with a passkey» of wp-login.php. Under it Draco puts a small form of its own
 * that goes through the same passwordless login (PasskeyLogin::authenticate, via wp-login.php) and comes
 * back to My account. Once logged in, a customer without a passkey is invited to add one.
 *
 * A passkey only offers a quicker login: it never makes the password login ask for more unless the
 * person adds one (Mfa::chosenBy), and the site can switch the offer off (Mfa::OPTION_OPTIONAL).
 */
final class ShopLogin
{
    public static function boot(): void
    {
        if (!PasskeyLogin::enabled()) {
            return;
        }
        add_action('template_redirect', [self::class, 'cookie']);
        add_action('woocommerce_after_customer_login_form', [self::class, 'render']);
        add_action('woocommerce_account_dashboard', [self::class, 'invite']);
    }

    /** The challenge cookie must be set before the page is sent: only on My account, logged out. */
    public static function cookie(): void
    {
        if (!is_user_logged_in() && function_exists('is_account_page') && is_account_page()) {
            PasskeyLogin::cookie();
        }
    }

    /** Under WooCommerce's login form (a form of its own: forms cannot be nested). */
    public static function render(): void
    {
        $cid = PasskeyLogin::cid();
        if ($cid === '' || is_user_logged_in() || !Passkeys::available()) {
            return;
        }
        $back = function_exists('wc_get_page_permalink') ? (string) wc_get_page_permalink('myaccount') : '';
        $options = Passkeys::webauthn(true)->requestOptions(Passkeys::newChallenge('login_' . $cid), []);
        echo '<form method="post" action="' . esc_url(wp_login_url()) . '" class="draco-pk-shop" style="margin:1.5em 0">';
        echo '<input type="hidden" name="draco_pk_login" value="' . esc_attr(wp_create_nonce(PasskeyLogin::NONCE)) . '">';
        echo '<input type="hidden" name="redirect_to" value="' . esc_attr($back !== '' ? $back : home_url('/')) . '">';
        echo Passkeys::button('get', $options, __('Log in with a passkey', 'draco-insomnis'), 'button woocommerce-button wp-element-button'); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Passkeys::button escapes
        echo '</form>';
        // In the footer, not inline: My account is page content, and its filters break an inline script.
        wp_register_script('draco-insomnis-passkeys', '', [], DRACO_INSOMNIS_VERSION, true);
        wp_enqueue_script('draco-insomnis-passkeys');
        wp_add_inline_script('draco-insomnis-passkeys', Passkeys::script());
    }

    /** My account → Dashboard: one line for someone who could log in faster. */
    public static function invite(): void
    {
        $user = wp_get_current_user();
        if ($user->ID === 0 || !Mfa::canEnrol($user) || !Passkeys::available() || Passkeys::has((int) $user->ID)) {
            return;
        }
        echo '<p class="draco-pk-invite">' . esc_html__('Log in faster next time: add a passkey and use your fingerprint, face or PIN instead of your password.', 'draco-insomnis')
            . ' <a href="' . esc_url(admin_url('users.php?page=' . PasskeyScreen::SLUG)) . '">' . esc_html__('Add a passkey', 'draco-insomnis') . '</a><br><strong>' . esc_html__('Only on a phone or computer that nobody else uses.', 'draco-insomnis') . '</strong></p>';
    }
}
