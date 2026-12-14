<?php

declare(strict_types=1);

namespace DracoInsomnis\Login;

use DracoInsomnis\Admin\Brand;
use DracoInsomnis\Input;

defined('ABSPATH') || exit;

/**
 * Users → Passkeys (docs/adr/0009): each person adds a passkey (their phone, computer or security key),
 * names it, sees when it was last used, renames or removes it. Removing one asks for the password. An
 * administrator can remove someone's passkeys from that person's profile (a lost phone); the person is
 * told by e-mail and the record says who did it. The browser does the passkey work; nothing leaves the site.
 */
final class PasskeyScreen
{
    public const SLUG = 'draco-passkeys';
    private const ACTION = 'draco_passkeys';
    private const RESET = 'draco_passkeys_reset';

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
        $title = __('Passkeys', 'draco-insomnis');
        add_users_page($title, $title, 'read', self::SLUG, [self::class, 'render']);
    }

    public static function enqueue(): void
    {
        if (Input::get('page') !== self::SLUG) {
            return;
        }
        wp_register_script('draco-insomnis-passkeys', '', [], DRACO_INSOMNIS_VERSION, true);
        wp_enqueue_script('draco-insomnis-passkeys');
        wp_add_inline_script('draco-insomnis-passkeys', Passkeys::script() . self::enterScript());
    }

    private static function regKey(int $userId): string
    {
        return 'reg_' . $userId;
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
        if (!Mfa::active() || !Mfa::canEnrol($user) || !Passkeys::available()) {
            $result = 'notneeded';
        } elseif ($do === 'add') {
            $result = self::add($user);
        } elseif ($do === 'rename') {
            $result = Passkeys::rename($id, Input::post('pk'), Input::post('name')) ? 'renamed' : 'missing';
        } elseif ($do === 'remove') {
            $pk = Passkeys::find($id, Input::post('pk'));
            $password = isset($_POST['password']) && is_string($_POST['password']) ? wp_unslash($_POST['password']) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- a password, compared as typed
            if ($pk === null) {
                $result = 'missing';
            } elseif (!wp_check_password($password, (string) $user->user_pass, $id)) {
                Mfa::recordFailure();
                $result = 'badpassword';
            } else {
                Passkeys::remove($id, (string) $pk['id']);
                /* translators: %s: name of the passkey */
                AppFactor::tell($user, 'passkey_removed', sprintf(__('The passkey «%s» was removed from your account.', 'draco-insomnis'), (string) $pk['name']));
                $result = 'removed';
            }
        } elseif ($do === 'only_on' || $do === 'only_off') {
            $result = self::only($user, $do === 'only_on');
        }
        wp_safe_redirect(admin_url('users.php?page=' . self::SLUG . '&result=' . $result));
        exit;
    }

    /** «Log in only with my passkey»: on needs the password and the warning read; off needs the password. */
    private static function only(\WP_User $user, bool $on): string
    {
        $id = (int) $user->ID;
        $password = isset($_POST['password']) && is_string($_POST['password']) ? wp_unslash($_POST['password']) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.NonceVerification.Missing -- a password, compared as typed; the nonce was checked in save()
        if ($on && !PasskeyOnly::canChoose($id)) {
            return 'missing';
        }
        if ($on && Input::post('understood') !== '1') {
            return 'mustagree';
        }
        if (!wp_check_password($password, (string) $user->user_pass, $id)) {
            Mfa::recordFailure();

            return 'badpassword_only';
        }
        PasskeyOnly::set($id, $on);
        AppFactor::tell($user, $on ? 'passkey_only_on' : 'passkey_only_off', $on
            ? __('Your account now opens only with a passkey: the password alone, the code by e-mail and the login app are no longer accepted. If this was not you, contact the site administrator at once.', 'draco-insomnis')
            : __('Your account accepts the password with the code by e-mail or the login app again.', 'draco-insomnis'));

        return $on ? 'only_on' : 'only_off';
    }

    private static function add(\WP_User $user): string
    {
        $id = (int) $user->ID;
        // The form was sent without the passkey: Enter in the name field. Only the button makes one.
        if (Input::post('pk_client') === '') {
            return 'nokey';
        }
        $challenge = Passkeys::takeChallenge(self::regKey($id));
        $got = Passkeys::posted(true);
        if ($challenge === '') {
            return 'expired';
        }
        if ($got === null) {
            return 'failed';
        }
        $reg = Passkeys::webauthn(false)->register($got['pk_client'], $got['pk_attestation'], $challenge);
        if ($reg['result'] !== 'ok') {
            CoSign::auditEndpoint('login:passkey_refused', $user, ['user_id' => $id, 'reason' => $reg['result'], 'timestamp' => time()]);

            return 'failed';
        }
        $added = Passkeys::add($id, $reg, Input::post('name'));
        if ($added !== 'ok') {
            return $added;
        }
        $name = (string) (Passkeys::find($id, $reg['id'])['name'] ?? '');
        /* translators: %s: name of the passkey */
        AppFactor::tell($user, 'passkey_added', sprintf(__('A passkey, «%s», was added to your account. It can be used to log in.', 'draco-insomnis'), $name), ['alg' => $reg['alg'], 'synced' => $reg['be']]);

        return 'added';
    }

    /** An administrator removes someone else's passkeys (a lost phone). */
    public static function reset(): void
    {
        $target = Input::getInt('user');
        check_admin_referer(self::RESET . '_' . $target);
        $admin = wp_get_current_user();
        $user = get_userdata($target);
        if (!$user instanceof \WP_User || $target === (int) $admin->ID || !current_user_can('manage_options') || !current_user_can('edit_user', $target)) {
            wp_die(esc_html__('You are not allowed to do this.', 'draco-insomnis'), 403);
        }
        if (Passkeys::removeAll($target) > 0) {
            /* translators: %s: administrator's name */
            AppFactor::tell($user, 'passkey_reset', sprintf(__('%s removed the passkeys of your account. You can add new ones in Users → Passkeys.', 'draco-insomnis'), $admin->display_name !== '' ? $admin->display_name : $admin->user_login), ['by_user_id' => (int) $admin->ID, 'by' => $admin->user_login]);
        }
        wp_safe_redirect(add_query_arg(['user_id' => $target, 'draco_pk' => 'reset'], admin_url('user-edit.php')) . '#draco-passkeys');
        exit;
    }

    public static function profileSection(\WP_User $user): void
    {
        $id = (int) $user->ID;
        if (!current_user_can('manage_options') || $id === get_current_user_id() || !Mfa::appliesTo($user)) {
            return;
        }
        echo '<h2 id="draco-passkeys">' . esc_html__('Passkeys', 'draco-insomnis') . '</h2><table class="form-table" role="presentation"><tr><th>' . esc_html__('Draco Insomnis', 'draco-insomnis') . '</th><td>';
        if (Input::get('draco_pk') === 'reset') {
            echo '<p><strong>' . esc_html__('The passkeys were removed. The person was told by e-mail.', 'draco-insomnis') . '</strong></p>';
        }
        $n = count(Passkeys::all($id));
        if ($n > 0) {
            /* translators: %d: number of passkeys */
            echo '<p>' . esc_html(sprintf(__('Passkeys: %d', 'draco-insomnis'), $n)) . '</p>';
            if (PasskeyOnly::on($id)) {
                echo '<p>' . esc_html__('This person logs in only with a passkey. Removing the passkeys lets them log in with the password and the other second steps again.', 'draco-insomnis') . '</p>';
            }
            $url = wp_nonce_url(add_query_arg(['action' => self::RESET, 'user' => $id], admin_url('admin-post.php')), self::RESET . '_' . $id);
            echo '<p><a class="button" href="' . esc_url($url) . '" onclick="return confirm(' . esc_attr((string) wp_json_encode(__('Remove all of this person\'s passkeys? They log in with their password and the other second steps until they add new ones.', 'draco-insomnis'))) . ')">' . esc_html__('Remove the passkeys (lost phone)', 'draco-insomnis') . '</a></p>';
        } else {
            echo '<p>' . esc_html__('No passkeys.', 'draco-insomnis') . '</p>';
        }
        echo '</td></tr></table>';
    }

    public static function render(): void
    {
        $user = wp_get_current_user();
        $id = (int) $user->ID;
        $result = sanitize_key(Input::get('result'));
        $messages = [
            'added' => ['success', __('Passkey added. Next time, after your password, the login asks for it.', 'draco-insomnis')],
            'renamed' => ['success', __('Name changed.', 'draco-insomnis')],
            'removed' => ['success', __('Passkey removed.', 'draco-insomnis')],
            'full' => ['error', __('You already have the most passkeys this site keeps. Remove one first.', 'draco-insomnis')],
            'duplicate' => ['info', __('That passkey is already on this site.', 'draco-insomnis')],
            'expired' => ['error', __('It took too long. Try again.', 'draco-insomnis')],
            'failed' => ['error', __('The passkey could not be checked. Try again.', 'draco-insomnis')],
            'badpassword' => ['error', __('Wrong password. Nothing was removed.', 'draco-insomnis')],
            'missing' => ['error', __('That passkey is no longer there.', 'draco-insomnis')],
            'cancelled' => ['warning', __('Cancelled.', 'draco-insomnis')],
            'only_on' => ['success', __('Done: your account now opens only with your passkey.', 'draco-insomnis')],
            'only_off' => ['success', __('The other ways to log in work again.', 'draco-insomnis')],
            'mustagree' => ['error', __('Tick the box to confirm you read the warning. Nothing changed.', 'draco-insomnis')],
            'badpassword_only' => ['error', __('Wrong password. Nothing changed.', 'draco-insomnis')],
            'nokey' => ['warning', __('No passkey was added. Pressing Enter does not add one: type the name if you want, then press «Add a passkey» and confirm on your device.', 'draco-insomnis')],
        ];
        Brand::open(__('Passkeys', 'draco-insomnis'), __('A passkey is a key kept by your phone, computer or a security key, unlocked with your fingerprint, face or PIN. It only works on this site, so a fake page cannot catch it, and this site keeps only its public half.', 'draco-insomnis'));
        if (isset($messages[$result])) {
            Brand::intoPanel(static function () use ($messages, $result): void {
                Brand::notice($messages[$result][0], $messages[$result][1]);
            });
        }
        AccountCard::backLink();
        if (!Mfa::active() || !Mfa::canEnrol($user)) {
            Brand::notice('info', __('Your account does not use the two-step login on this site, so there is nothing to set up here.', 'draco-insomnis'));
            Brand::close();

            return;
        }
        if (!Passkeys::available()) {
            Brand::notice('warning', __('Passkeys need the site to be served over HTTPS.', 'draco-insomnis'));
            Brand::close();

            return;
        }
        $list = Passkeys::all($id);
        Brand::card('admin-network', __('Your passkeys', 'draco-insomnis'), '', Brand::pill(Brand::stateLabel($list !== [] ? 'on' : 'off'), $list !== [] ? 'on' : 'off'));
        echo '<div class="draco-table-wrap"><table class="widefat striped draco-table"><thead><tr><th>' . esc_html__('Name', 'draco-insomnis') . '</th><th>' . esc_html__('Added', 'draco-insomnis') . '</th><th>' . esc_html__('Last used', 'draco-insomnis') . '</th><th>' . esc_html__('Kind', 'draco-insomnis') . '</th><th>' . esc_html__('Action', 'draco-insomnis') . '</th></tr></thead><tbody>';
        $fmt = (string) get_option('date_format') . ' ' . (string) get_option('time_format');
        foreach ($list as $p) {
            echo '<tr><td><strong>' . esc_html((string) $p['name']) . '</strong></td><td>' . esc_html(wp_date($fmt, (int) $p['created'])) . '</td><td>' . esc_html((int) $p['used'] > 0 ? wp_date($fmt, (int) $p['used']) : __('Not yet', 'draco-insomnis')) . '</td>'
                . '<td>' . esc_html(!empty($p['be']) ? __('Synced (on your other devices too)', 'draco-insomnis') : __('On this device or key only', 'draco-insomnis')) . '</td><td>';
            echo '<details class="draco-details"><summary class="button button-small">' . esc_html__('Rename', 'draco-insomnis') . '</summary>';
            self::open('rename');
            echo '<input type="hidden" name="pk" value="' . esc_attr((string) $p['id']) . '"><div class="draco-field"><label>' . esc_html__('Name', 'draco-insomnis') . ' <input type="text" name="name" maxlength="60" value="' . esc_attr((string) $p['name']) . '" required></label></div>';
            submit_button(__('Save', 'draco-insomnis'), 'primary small', 'submit', false);
            echo '</form></details> ';
            echo '<details class="draco-details"><summary class="button button-small">' . esc_html__('Remove', 'draco-insomnis') . '</summary>';
            self::open('remove');
            echo '<input type="hidden" name="pk" value="' . esc_attr((string) $p['id']) . '"><div class="draco-field"><label>' . esc_html__('Your password', 'draco-insomnis') . ' <input type="password" name="password" autocomplete="current-password" required></label></div>';
            submit_button(__('Remove this passkey', 'draco-insomnis'), 'secondary small', 'submit', false);
            echo '</form></details></td></tr>';
        }
        if ($list === []) {
            Brand::emptyRow(5, __('No passkeys yet. Your second step is the login app or a code by e-mail.', 'draco-insomnis'), 'info');
        }
        echo '</tbody></table></div>';
        Brand::notice('warning', __('Never add a passkey on a computer, tablet or phone that other people use (family, work, a library or an internet café). Anyone who can unlock that device with its PIN, fingerprint or face could log in to your account without a password. If you did, remove that passkey here now.', 'draco-insomnis'));
        if (count($list) < Passkeys::MAX) {
            $site = wp_specialchars_decode((string) get_bloginfo('name'), ENT_QUOTES);
            $options = Passkeys::webauthn(false)->creationOptions(
                Passkeys::newChallenge(self::regKey($id)),
                Passkeys::handle($id),
                (string) $user->user_login,
                $user->display_name !== '' ? (string) $user->display_name : (string) $user->user_login,
                $site !== '' ? $site : (string) wp_parse_url(home_url(), PHP_URL_HOST),
                Passkeys::ids($id)
            );
            self::open('add', 'draco-pk-add');
            echo '<div class="draco-field"><label for="draco-pk-name">' . esc_html__('A name for it (optional)', 'draco-insomnis') . '</label><input id="draco-pk-name" type="text" name="name" maxlength="60" placeholder="' . esc_attr__('For example: my phone', 'draco-insomnis') . '" aria-describedby="draco-pk-how"></div>';
            echo '<p id="draco-pk-how" class="description">' . esc_html__('Then press «Add a passkey»: your device asks for your fingerprint, face or PIN. Pressing Enter does not add it.', 'draco-insomnis') . '</p>';
            echo Passkeys::button('create', $options, __('Add a passkey', 'draco-insomnis')); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Passkeys::button escapes
            echo '</form>';
        }
        Brand::cardEnd();
        if (PasskeyOnly::canChoose($id)) {
            self::onlyCard($id);
        }
        Brand::card('lightbulb', __('Good to know', 'draco-insomnis'), '', '', 'info');
        echo '<ul class="draco-list">';
        foreach ([
            ['smartphone', __('Add one on each device you log in from, or use a synced one: your phone\'s passkeys follow you to your other devices of the same make.', 'draco-insomnis')],
            ['lock', __('With a passkey you can also log in without typing your password: «Log in with a passkey» on the login page.', 'draco-insomnis')],
            ['email-alt', __('Your login app, backup codes and the code by e-mail keep working: the login offers them under the passkey.', 'draco-insomnis')],
            ['admin-users', __('Lost a phone? Remove its passkey here, or ask an administrator to remove your passkeys.', 'draco-insomnis')],
        ] as [$icon, $item]) {
            echo '<li><span class="dashicons dashicons-' . esc_attr($icon) . '" aria-hidden="true"></span>' . esc_html($item) . '</li>';
        }
        echo '</ul>';
        Brand::cardEnd();
        Brand::close();
    }

    /** «Log in only with my passkey»: what it does, the warnings, and the switch (with the password). */
    private static function onlyCard(int $id): void
    {
        $on = PasskeyOnly::on($id);
        Brand::card('shield', __('Log in only with my passkey', 'draco-insomnis'), $on
            ? __('On: your account opens only with a passkey. The password alone, the code by e-mail and the login app are not accepted.', 'draco-insomnis')
            : __('Switch it on and your account opens only with a passkey: a stolen password, even with your e-mail, is not enough.', 'draco-insomnis'), Brand::pill(Brand::stateLabel($on ? 'on' : 'off'), $on ? 'on' : 'off'));
        if (!$on) {
            Brand::notice('error', __('Never add a passkey on a computer, tablet or phone that other people use (family, work, a library or an internet café). Anyone who can unlock that device with its PIN, fingerprint or face could log in to your account without a password. If you did, remove that passkey here now.', 'draco-insomnis'));
            Brand::notice('warning', __('If you lose every device that holds your passkey, an administrator of this site can let you back in by removing your passkeys; an approved administrator can also use «Get back in by uploading a file to the server», if it is on. Add a second passkey (another device, or a security key) before you switch this on.', 'draco-insomnis'));
        }
        self::open($on ? 'only_off' : 'only_on', 'draco-pk-only');
        if (!$on) {
            echo '<p><label><input type="checkbox" name="understood" value="1" required> ' . esc_html__('I understand: my passkeys are only on devices that only I use, and I know how to get back in if I lose them.', 'draco-insomnis') . '</label></p>';
        }
        echo '<div class="draco-field"><label>' . esc_html__('Your password', 'draco-insomnis') . ' <input type="password" name="password" autocomplete="current-password" required></label></div>';
        submit_button($on ? __('Allow the other ways again', 'draco-insomnis') : __('Log in only with my passkey', 'draco-insomnis'), $on ? 'secondary' : 'primary', 'submit', false);
        echo '</form>';
        Brand::cardEnd();
    }

    /** Enter in the name field does not send the form: it says to press the button, and points at it. */
    private static function enterScript(): string
    {
        $text = (string) wp_json_encode(__('Pressing Enter does not add a passkey. Press «Add a passkey» and confirm on your device.', 'draco-insomnis'));

        return ';(function(){var f=document.getElementById("draco-pk-name");if(!f){return;}f.addEventListener("keydown",function(e){if(e.key!=="Enter"){return;}e.preventDefault();var form=f.form,b=form&&form.querySelector("[data-draco-passkey]"),m=form&&form.querySelector(".draco-pk-msg");if(m){m.textContent=' . $text . ';m.hidden=false;}if(b){b.focus();}});})();';
    }

    private static function open(string $do, string $class = 'draco-inline'): void
    {
        echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '" class="' . esc_attr($class) . '">';
        wp_nonce_field(self::ACTION);
        echo '<input type="hidden" name="action" value="' . esc_attr(self::ACTION) . '"><input type="hidden" name="do" value="' . esc_attr($do) . '">';
    }
}
