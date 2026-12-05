<?php

declare(strict_types=1);

namespace DracoInsomnis\Login;

use DracoInsomnis\Input;

defined('ABSPATH') || exit;

/**
 * WooCommerce's My account → Account details: a card with the person's passkeys and login app, and
 * the links to set them up. The set-up itself happens on the two screens of Users (PasskeyScreen,
 * AppScreen), which WooCommerce would otherwise keep customers out of: they are let in to those two
 * pages only, and the pages show a link back to My account.
 */
final class AccountCard
{
    public static function register(): void
    {
        add_action('woocommerce_after_edit_account_form', [self::class, 'render']);
        add_filter('woocommerce_prevent_admin_access', [self::class, 'letIn']);
    }

    /** @param mixed $prevent WooCommerce's answer: keep this person out of wp-admin. */
    public static function letIn($prevent)
    {
        if ($prevent && in_array(Input::get('page'), [PasskeyScreen::SLUG, AppScreen::SLUG], true) && Mfa::canEnrol(wp_get_current_user())) {
            return false;
        }

        return $prevent;
    }

    /** The address of My account → Account details, or '' without WooCommerce. */
    public static function accountUrl(): string
    {
        if (!function_exists('wc_get_page_permalink') || !function_exists('wc_get_endpoint_url')) {
            return '';
        }
        $page = (string) wc_get_page_permalink('myaccount');

        return $page !== '' ? (string) wc_get_endpoint_url('edit-account', '', $page) : '';
    }

    /** On the two screens, for someone who came from the shop: the way back. */
    public static function backLink(): void
    {
        $url = self::accountUrl();
        if ($url === '' || current_user_can('edit_posts')) {
            return;
        }
        echo '<p class="draco-back"><a href="' . esc_url($url) . '">' . esc_html__('← Back to My account', 'draco-insomnis') . '</a></p>';
    }

    public static function render(): void
    {
        $user = wp_get_current_user();
        if ($user->ID === 0 || !Mfa::active() || !Mfa::canEnrol($user)) {
            return;
        }
        $id = (int) $user->ID;
        $required = Mfa::requiredFor($user);
        $keys = Passkeys::available() ? count(Passkeys::all($id)) : -1;
        $app = AppFactor::enabled($id);
        $on = $required || $keys > 0 || $app;
        echo '<section class="draco-account-security" id="draco-account-security" style="margin-top:2em">';
        echo '<h3>' . esc_html__('Passkeys and login app', 'draco-insomnis') . '</h3>';
        if ($required) {
            echo '<p>' . esc_html__('Your account asks for a second step after the password. A passkey or the login app makes it quicker than waiting for an e-mail.', 'draco-insomnis') . '</p>';
        } elseif ($on) {
            echo '<p>' . esc_html__('Your login asks for a second step after the password, so a stolen password alone is not enough to get into your account.', 'draco-insomnis') . '</p>';
        } else {
            echo '<p>' . esc_html__('Optional: add a passkey (your fingerprint, face or PIN) or set up an authenticator app, and a stolen password alone will no longer be enough to get into your account.', 'draco-insomnis') . '</p>';
        }
        echo '<ul>';
        if ($keys >= 0) {
            $label = $keys > 0
                /* translators: %d: number of passkeys */
                ? sprintf(__('Passkeys: %d', 'draco-insomnis'), $keys)
                : __('No passkey yet', 'draco-insomnis');
            echo '<li>' . esc_html($label) . ' · <a href="' . esc_url(admin_url('users.php?page=' . PasskeyScreen::SLUG)) . '">'
                . esc_html($keys > 0 ? __('Manage passkeys', 'draco-insomnis') : __('Add a passkey', 'draco-insomnis')) . '</a></li>';
        }
        echo '<li>' . esc_html($app ? __('Login app: on', 'draco-insomnis') : __('Login app: off', 'draco-insomnis')) . ' · <a href="' . esc_url(admin_url('users.php?page=' . AppScreen::SLUG)) . '">'
            . esc_html($app ? __('Manage the login app', 'draco-insomnis') : __('Set up the login app', 'draco-insomnis')) . '</a></li>';
        echo '</ul></section>';
    }
}
