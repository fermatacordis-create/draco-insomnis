<?php

declare(strict_types=1);

namespace DracoInsomnis\Login;

use DracoInsomnis\Admin\Brand;
use DracoInsomnis\Input;

defined('ABSPATH') || exit;

/**
 * Users → Login app (docs/adr/0003): each person sets up their authenticator app, gets ten backup
 * codes, asks for new ones or switches the app off. An administrator can switch it off for someone who
 * lost their phone, from that person's profile. The QR code is drawn in the browser by the bundled
 * qrcode-generator (MIT); the secret never leaves the site.
 */
final class AppScreen
{
    public const SLUG = 'draco-login-app';
    private const ACTION = 'draco_login_app';
    private const RESET = 'draco_login_app_reset';
    /** assets/lib/qrcode-generator/qrcode.js as published in qrcode-generator 2.0.4 (checked by the unit tests). */
    public const QR_SHA256 = '79ec86f82856005b1c887905cfccfcfbec3821ca61c7fd5a952faa5f778f791c';
    public const QR_VERSION = '2.0.4';

    public static function register(): void
    {
        add_action('admin_menu', [self::class, 'menu']);
        add_action('admin_post_' . self::ACTION, [self::class, 'save']);
        add_action('admin_post_' . self::RESET, [self::class, 'reset']);
        add_action('admin_enqueue_scripts', [self::class, 'enqueue']);
        add_action('edit_user_profile', [self::class, 'profileSection']);
    }

    public static function menu(): void
    {
        $title = __('Login app', 'draco-insomnis');
        add_users_page($title, $title, 'read', self::SLUG, [self::class, 'render']);
    }

    /** The light of the tab: 'on' with the app, 'off' without. */
    public static function state(int $userId): string
    {
        return AppFactor::enabled($userId) ? 'on' : 'off';
    }

    public static function enqueue(): void
    {
        if (Input::get('page') !== self::SLUG) {
            return;
        }
        // The QR library only while a set-up is under way; the buttons for the codes always.
        if (AppFactor::pendingSecret(get_current_user_id()) !== '') {
            wp_enqueue_script('draco-insomnis-qrcode', plugins_url('assets/lib/qrcode-generator/qrcode.js', DRACO_INSOMNIS_FILE), [], self::QR_VERSION, true);
            wp_add_inline_script('draco-insomnis-qrcode', self::script());

            return;
        }
        wp_register_script('draco-insomnis-login-app', '', [], DRACO_INSOMNIS_VERSION, true);
        wp_enqueue_script('draco-insomnis-login-app');
        wp_add_inline_script('draco-insomnis-login-app', self::script());
    }

    /** Draws the QR code and gives the backup codes their «Download» and «Copy» buttons. */
    private static function script(): string
    {
        $name = sanitize_file_name(wp_parse_url(home_url(), PHP_URL_HOST) . '-backup-codes.txt');

        return '(function(){'
            . 'var q=document.getElementById("draco-app-qr");'
            . 'if(q&&typeof window.qrcode==="function"){var c=window.qrcode(0,"M");c.addData(q.getAttribute("data-uri"));c.make();'
            . 'q.innerHTML=c.createSvgTag({cellSize:4,margin:16,scalable:true,title:q.getAttribute("data-title")});q.hidden=false;}'
            . 'var l=document.getElementById("draco-codes");if(!l){return;}'
            . 'var t=l.getAttribute("data-text");'
            . 'var d=document.getElementById("draco-codes-dl");if(d){d.hidden=false;d.addEventListener("click",function(){'
            . 'var a=document.createElement("a");a.href=URL.createObjectURL(new Blob([t],{type:"text/plain"}));a.download=' . wp_json_encode($name) . ';'
            . 'document.body.appendChild(a);a.click();setTimeout(function(){URL.revokeObjectURL(a.href);a.remove();},500);});}'
            . 'var k=document.getElementById("draco-codes-copy");if(k&&navigator.clipboard){k.hidden=false;k.addEventListener("click",function(){'
            . 'navigator.clipboard.writeText(t).then(function(){k.textContent=k.getAttribute("data-done");});});}'
            . '})();';
    }

    public static function save(): void
    {
        $user = wp_get_current_user();
        if ($user->ID === 0) {
            wp_die('', 403);
        }
        check_admin_referer(self::ACTION);
        $id = (int) $user->ID;
        $do = Input::post('do');
        $result = 'cancelled';
        if (!Mfa::active() || !Mfa::canEnrol($user)) {
            $result = 'notneeded';
        } elseif ($do === 'begin') {
            if (AppFactor::enabled($id)) {
                $result = 'already';
            } elseif (!AppFactor::available()) {
                $result = 'noopenssl';
            } else {
                AppFactor::begin($id);
                $result = 'begun';
            }
        } elseif ($do === 'confirm') {
            $codes = [];
            $result = AppFactor::confirm($id, Input::postDigits('code'), $codes);
            if ($result === 'on') {
                AppFactor::tell($user, 'app_on', __('The login app was switched on for your account. From now on it gives your login code.', 'draco-insomnis'));
            }
        } elseif ($do === 'codes' || $do === 'off') {
            $result = self::withProof($user, $do);
        } else {
            AppFactor::cancel($id);
        }
        wp_safe_redirect(admin_url('users.php?page=' . self::SLUG . '&result=' . $result));
        exit;
    }

    /** New backup codes, or switching the app off: both need a code from the app or a backup code. */
    private static function withProof(\WP_User $user, string $do): string
    {
        $id = (int) $user->ID;
        if (!AppFactor::enabled($id)) {
            return 'cancelled';
        }
        if (!AppFactor::tryLeft($id)) {
            return 'limit';
        }
        if (AppFactor::check($id, Input::post('proof')) === '') {
            return 'bad';
        }
        if ($do === 'codes') {
            AppFactor::newCodes($id);
            AppFactor::tell($user, 'app_codes', __('New backup codes were made for your account. The old ones no longer work.', 'draco-insomnis'));

            return 'codes';
        }
        AppFactor::disable($id);
        AppFactor::tell($user, 'app_off', __('The login app was switched off for your account. Your login code goes by e-mail again.', 'draco-insomnis'));

        return 'off';
    }

    /** An administrator switches off someone else's app (a lost phone). */
    public static function reset(): void
    {
        $target = Input::getInt('user');
        check_admin_referer(self::RESET . '_' . $target);
        $admin = wp_get_current_user();
        $user = get_userdata($target);
        if (!$user instanceof \WP_User || $target === (int) $admin->ID || !current_user_can('manage_options') || !current_user_can('edit_user', $target)) {
            wp_die(esc_html__('You are not allowed to do this.', 'draco-insomnis'), 403);
        }
        if (AppFactor::enabled($target) || AppFactor::unreadable($target)) {
            AppFactor::disable($target);
            /* translators: %s: administrator's name */
            AppFactor::tell($user, 'app_reset', sprintf(__('%s switched off the login app of your account. Your login code goes by e-mail again; you can set the app up again in Users → Login app.', 'draco-insomnis'), $admin->display_name !== '' ? $admin->display_name : $admin->user_login), ['by_user_id' => (int) $admin->ID, 'by' => $admin->user_login]);
        }
        wp_safe_redirect(add_query_arg(['user_id' => $target, 'draco_app' => 'reset'], admin_url('user-edit.php')) . '#draco-login-app');
        exit;
    }

    /** On someone else's profile: whether they use the app, and the button for a lost phone. */
    public static function profileSection(\WP_User $user): void
    {
        $id = (int) $user->ID;
        if (!current_user_can('manage_options') || $id === get_current_user_id() || !Mfa::appliesTo($user)) {
            return;
        }
        echo '<h2 id="draco-login-app">' . esc_html__('Login app', 'draco-insomnis') . '</h2><table class="form-table" role="presentation"><tr><th>' . esc_html__('Draco Insomnis', 'draco-insomnis') . '</th><td>';
        if (Input::get('draco_app') === 'reset') {
            echo '<p><strong>' . esc_html__('The login app was switched off. The person was told by e-mail.', 'draco-insomnis') . '</strong></p>';
        }
        if (AppFactor::enabled($id) || AppFactor::unreadable($id)) {
            /* translators: %d: number of backup codes left */
            echo '<p>' . esc_html(sprintf(__('Uses a login app. Backup codes left: %d.', 'draco-insomnis'), AppFactor::remaining($id))) . '</p>';
            $url = wp_nonce_url(add_query_arg(['action' => self::RESET, 'user' => $id], admin_url('admin-post.php')), self::RESET . '_' . $id);
            echo '<p><a class="button" href="' . esc_url($url) . '" onclick="return confirm(' . esc_attr((string) wp_json_encode(__('Switch off this person\'s login app? Their login code will go by e-mail until they set it up again.', 'draco-insomnis'))) . ')">' . esc_html__('Switch off the login app (lost phone)', 'draco-insomnis') . '</a></p>';
        } else {
            echo '<p>' . esc_html__('Gets the login code by e-mail (no login app).', 'draco-insomnis') . '</p>';
        }
        echo '</td></tr></table>';
    }

    public static function render(): void
    {
        $user = wp_get_current_user();
        $id = (int) $user->ID;
        $result = sanitize_key(Input::get('result'));
        $messages = [
            'begun' => ['info', __('Scan the code with your app, then type the six digits it shows.', 'draco-insomnis')],
            'on' => ['success', __('The login app is on. Keep your backup codes somewhere safe.', 'draco-insomnis')],
            'codes' => ['success', __('New backup codes made. The old ones no longer work.', 'draco-insomnis')],
            'off' => ['warning', __('The login app is off. Your login code goes by e-mail.', 'draco-insomnis')],
            'bad' => ['error', __('Wrong code.', 'draco-insomnis')],
            'limit' => ['error', __('Too many wrong codes. Wait a quarter of an hour and start again.', 'draco-insomnis')],
            'expired' => ['error', __('The set-up took too long. Start again.', 'draco-insomnis')],
            'already' => ['info', __('The login app is already on.', 'draco-insomnis')],
            'noopenssl' => ['error', __('This server\'s PHP has no OpenSSL, so the app\'s secret could not be kept encrypted.', 'draco-insomnis')],
            'cancelled' => ['warning', __('Cancelled.', 'draco-insomnis')],
        ];
        Brand::open(__('Login app', 'draco-insomnis'), __('A code from an authenticator app on your phone, instead of waiting for an e-mail. It works without signal or mail, and a stolen mailbox is no longer enough to log in as you.', 'draco-insomnis'));
        if (isset($messages[$result])) {
            Brand::notice($messages[$result][0], $messages[$result][1]);
        }
        AccountCard::backLink();
        if (!Mfa::active() || !Mfa::canEnrol($user)) {
            Brand::notice('info', __('Your account does not use the two-step login on this site, so there is nothing to set up here.', 'draco-insomnis'));
            Brand::close();

            return;
        }
        $shown = AppFactor::takeShown($id);
        if ($shown !== []) {
            self::codesCard($shown);
        }
        $secret = AppFactor::pendingSecret($id);
        if (AppFactor::enabled($id)) {
            self::onCard($id);
        } elseif ($secret !== '') {
            self::setupCard($user, $secret);
        } else {
            self::offCard($id, Mfa::requiredFor($user));
        }
        Brand::card('lightbulb', __('Good to know', 'draco-insomnis'), '', '', 'info');
        echo '<ul class="draco-list">';
        foreach ([
            ['smartphone', __('Any authenticator app works: the one in your password manager too. Codes change every 30 seconds and need no connection.', 'draco-insomnis')],
            ['email-alt', __('At login you can still ask for the code by e-mail, and your recovery e-mails keep working.', 'draco-insomnis')],
            ['tickets-alt', __('Each backup code works once. Use one when the phone is not at hand, and make new ones when few are left.', 'draco-insomnis')],
            ['admin-users', __('Lost your phone? Log in with a backup code or by e-mail and set the app up again, or ask an administrator to switch it off.', 'draco-insomnis')],
        ] as [$icon, $item]) {
            echo '<li><span class="dashicons dashicons-' . esc_attr($icon) . '" aria-hidden="true"></span>' . esc_html($item) . '</li>';
        }
        echo '</ul>';
        Brand::cardEnd();
        Brand::close();
    }

    private static function open(string $do, string $class = 'draco-inline'): void
    {
        echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '" class="' . esc_attr($class) . '">';
        wp_nonce_field(self::ACTION);
        echo '<input type="hidden" name="action" value="' . esc_attr(self::ACTION) . '"><input type="hidden" name="do" value="' . esc_attr($do) . '">';
    }

    /** @param list<string> $codes */
    private static function codesCard(array $codes): void
    {
        $site = wp_specialchars_decode((string) get_bloginfo('name'), ENT_QUOTES);
        /* translators: %s: site name */
        $text = sprintf(__('Backup codes for %s', 'draco-insomnis'), $site) . ' (' . wp_parse_url(home_url(), PHP_URL_HOST) . ")\n"
            . wp_date('Y-m-d H:i') . "\n\n" . implode("\n", $codes) . "\n\n" . __('Each code works once.', 'draco-insomnis') . "\n";
        Brand::card('tickets-alt', __('Your backup codes', 'draco-insomnis'), __('This is the only time they are shown. Download them or write them down now, and keep them away from your phone.', 'draco-insomnis'), Brand::pill(__('Shown once', 'draco-insomnis'), 'warn'), 'warn');
        echo '<ol id="draco-codes" class="draco-codes" data-text="' . esc_attr($text) . '">';
        foreach ($codes as $code) {
            echo '<li><code>' . esc_html($code) . '</code></li>';
        }
        echo '</ol><p class="draco-inline">';
        echo '<button type="button" class="button button-primary" id="draco-codes-dl" hidden>' . esc_html__('Download as text', 'draco-insomnis') . '</button>';
        echo '<button type="button" class="button" id="draco-codes-copy" data-done="' . esc_attr__('Copied', 'draco-insomnis') . '" hidden>' . esc_html__('Copy', 'draco-insomnis') . '</button>';
        echo '</p>';
        Brand::cardEnd();
    }

    private static function onCard(int $id): void
    {
        $left = AppFactor::remaining($id);
        /* translators: %s: date */
        $since = AppFactor::since($id) > 0 ? sprintf(__('On since %s', 'draco-insomnis'), wp_date((string) get_option('date_format'), AppFactor::since($id))) : '';
        Brand::card('smartphone', __('Login app', 'draco-insomnis'), $since, Brand::pill(Brand::stateLabel('on'), 'on'));
        /* translators: %1$d: codes left, %2$d: codes made */
        echo '<p>' . esc_html(sprintf(__('Backup codes left: %1$d of %2$d.', 'draco-insomnis'), $left, BackupCodes::COUNT)) . '</p>';
        if ($left <= 3) {
            echo '<p class="draco-callout is-warn"><span class="dashicons dashicons-warning" aria-hidden="true"></span><span>' . esc_html__('Few backup codes left: make new ones.', 'draco-insomnis') . '</span></p>';
        }
        $proof = static function (string $id): void {
            echo '<div class="draco-field"><label for="' . esc_attr($id) . '">' . esc_html__('Code from the app, or a backup code', 'draco-insomnis') . '</label>'
                . '<input id="' . esc_attr($id) . '" type="text" name="proof" maxlength="11" autocomplete="one-time-code" spellcheck="false" required></div>';
        };
        echo '<p class="description">' . esc_html__('New backup codes replace the old ones: those stop working as soon as the new ones are made.', 'draco-insomnis') . '</p>';
        echo '<details class="draco-details"><summary class="button">' . esc_html__('Make new backup codes', 'draco-insomnis') . '</summary>';
        self::open('codes');
        $proof('draco-proof-codes');
        submit_button(__('Make new codes', 'draco-insomnis'), 'primary', 'submit', false, ['id' => 'draco-app-codes']);
        echo '</form></details>';
        echo '<details class="draco-details"><summary class="button">' . esc_html__('Switch the app off', 'draco-insomnis') . '</summary>';
        self::open('off');
        $proof('draco-proof-off');
        submit_button(__('Switch off', 'draco-insomnis'), 'secondary', 'submit', false, ['id' => 'draco-app-off']);
        echo '</form></details>';
        Brand::cardEnd();
    }

    private static function setupCard(\WP_User $user, string $secret): void
    {
        $issuer = wp_specialchars_decode((string) get_bloginfo('name'), ENT_QUOTES);
        $issuer = $issuer !== '' ? $issuer : (string) wp_parse_url(home_url(), PHP_URL_HOST);
        $uri = Totp::uri($issuer, (string) $user->user_login, $secret);
        Brand::card('smartphone', __('Set up the login app', 'draco-insomnis'), __('Three steps, about a minute.', 'draco-insomnis'), Brand::pill(__('Waiting for confirmation', 'draco-insomnis'), 'warn'), 'warn');
        echo '<ol class="draco-steps">';
        echo '<li><strong>' . esc_html__('Open your authenticator app and add an account.', 'draco-insomnis') . '</strong></li>';
        echo '<li><strong>' . esc_html__('Scan this code', 'draco-insomnis') . '</strong>';
        echo '<div id="draco-app-qr" class="draco-qr" data-uri="' . esc_attr($uri) . '" data-title="' . esc_attr__('QR code for the login app', 'draco-insomnis') . '" hidden></div>';
        echo '<p>' . esc_html__('Or type this key in the app:', 'draco-insomnis') . ' <code class="draco-key">' . esc_html(Totp::grouped($secret)) . '</code></p>';
        echo '<p><a href="' . esc_attr($uri) . '">' . esc_html__('On this phone? Open it in the app', 'draco-insomnis') . '</a></p></li>';
        echo '<li><strong>' . esc_html__('Type the six digits the app shows', 'draco-insomnis') . '</strong>';
        self::open('confirm');
        echo '<div class="draco-field"><label for="draco-app-code">' . esc_html__('Code', 'draco-insomnis') . '</label><input id="draco-app-code" type="text" name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="one-time-code" required></div>';
        submit_button(__('Switch on', 'draco-insomnis'), 'primary', 'submit', false, ['id' => 'draco-app-confirm']);
        echo '</form></li></ol>';
        self::open('cancel', '');
        submit_button(__('Cancel', 'draco-insomnis'), 'link', 'submit', false, ['id' => 'draco-app-cancel']);
        echo '</form>';
        Brand::cardEnd();
    }

    private static function offCard(int $id, bool $required = true): void
    {
        if (AppFactor::unreadable($id)) {
            Brand::notice('warning', __('Your login app has to be set up again: this site\'s security keys (wp-config.php) changed, so its secret can no longer be read. Until then your code goes by e-mail.', 'draco-insomnis'));
        }
        Brand::card('smartphone', __('Login app', 'draco-insomnis'), $required ? __('Your login code now goes by e-mail.', 'draco-insomnis') : __('Optional: once it is on, your login asks for a code from the app after the password.', 'draco-insomnis'), Brand::pill(Brand::stateLabel('off')));
        self::open('begin', '');
        submit_button(__('Set up the login app', 'draco-insomnis'), 'primary', 'submit', false, ['id' => 'draco-app-begin']);
        echo '</form>';
        Brand::cardEnd();
    }
}
