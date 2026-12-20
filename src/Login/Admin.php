<?php

declare(strict_types=1);

namespace DracoInsomnis\Login;

use DracoInsomnis\Admin\Brand;
use DracoInsomnis\Input;

defined('ABSPATH') || exit;

/** The owner's screen for the two-step login. */
final class Admin
{
    public const SLUG = 'draco-insomnis-login';
    private const ACTION = 'draco_mfa_admin';

    public static function register(): void
    {
        add_action('admin_menu', [self::class, 'menu'], 12);
        add_action('admin_post_' . self::ACTION, [self::class, 'save']);
    }

    public static function menu(): void
    {
        $title = __('Two-step login', 'draco-insomnis');
        if (Brand::nestedParent() !== '') {
            return; // Brand::menuNested() registers it inside the host plugin's menu.
        }
        add_submenu_page(Brand::PARENT, $title, $title, 'manage_options', self::SLUG, [self::class, 'render']);
    }

    public static function save(): void
    {
        if (!current_user_can('manage_options')) {
            wp_die(esc_html__('You are not allowed to do this.', 'draco-insomnis'), 403);
        }
        check_admin_referer(self::ACTION);
        if (Input::post('do') === 'lock') {
            self::saveLock();
        }
        if (Input::post('do') === 'passwords') {
            $min = Input::postInt('pwd_min');
            update_option(Passwords::OPTION_MIN, $min >= 8 && $min <= 64 ? $min : 0);
            update_option(Passwords::OPTION_BREACHED, empty($_POST['pwd_breached']) ? 'no' : 'yes');
            wp_safe_redirect(admin_url('admin.php?page=' . self::SLUG . '&result=ok#draco-passwords'));
            exit;
        }
        $result = 'ok';
        $wanted = !empty($_POST['enabled']);
        if ($wanted && get_option(Mfa::OPTION_ENABLED, 'no') !== 'yes' && Mfa::blocker() !== '') {
            $wanted = false;
            $result = 'blocked';
        }
        update_option(Mfa::OPTION_ENABLED, $wanted ? 'yes' : 'no');
        $who = sanitize_key((string) ($_POST['who'] ?? 'admins'));
        update_option(Mfa::OPTION_WHO, in_array($who, ['admins', 'editors', 'all'], true) ? $who : 'admins');
        update_option(Mfa::OPTION_OPTIONAL, empty($_POST['optional']) ? 'no' : 'yes');
        update_option(Mfa::OPTION_TRUST, empty($_POST['trust']) ? 'no' : 'yes');
        update_option(PasskeyLogin::OPTION, empty($_POST['passkey_login']) ? 'no' : 'yes');
        update_option(StepUp::OPTION, empty($_POST['stepup']) ? 'no' : 'yes');
        $minutes = isset($_POST['stepup_minutes']) ? (int) $_POST['stepup_minutes'] : 10; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- checked above
        update_option(StepUp::OPTION_MINUTES, (string) ($minutes >= 5 && $minutes <= 15 ? $minutes : 10));
        update_option(StepUp::OPTION_NOPASSKEY, Input::post('stepup_nopasskey') === 'deny' ? 'deny' : 'email');
        update_option(RecoveryFile::OPTION, empty($_POST['recovery_file']) ? 'no' : 'yes');
        $cosign = !empty($_POST['cosign']);
        // Never switched on when nobody could co-sign your own next login.
        if ($cosign && get_option(CoSign::OPTION_ENABLED, 'no') !== 'yes' && !CoSign::reachableFor(wp_get_current_user())) {
            $cosign = false;
            $result = 'cosign_blocked';
        }
        update_option(CoSign::OPTION_ENABLED, $cosign ? 'yes' : 'no');
        $remember = $cosign && !empty($_POST['cosign_remember']);
        update_option(CoSignMemory::OPTION, $remember ? 'yes' : 'no');
        if (!$remember) {
            CoSignMemory::forgetAll();
        }
        if (empty($_POST['trust'])) {
            TrustedDevice::revokeAll(get_current_user_id());
        }
        wp_safe_redirect(admin_url('admin.php?page=' . self::SLUG . '&result=' . $result));
        exit;
    }

    /** Switch the privileged accounts lock on or off, approve or withdraw an account. */
    private static function saveLock(): void
    {
        $result = 'ok';
        $me = wp_get_current_user();
        $user = Input::postInt('user');
        if (Input::post('approve') !== '' && $user > 0 && AccountLock::active()) {
            $target = get_userdata($user);
            if ($target instanceof \WP_User) {
                AccountLock::approve($target);
            }
        } elseif (Input::post('revoke') !== '' && $user > 0 && $user !== (int) $me->ID) {
            AccountLock::revoke($user);
        } elseif (Input::post('switch') !== '') {
            if (Input::post('lock_enabled') === '') {
                AccountLock::disable();
            } elseif (AccountLock::blocker() !== '') {
                $result = 'lock_blocked';
            } elseif (!AccountLock::active()) {
                AccountLock::enable($me);
            }
        }
        wp_safe_redirect(admin_url('admin.php?page=' . self::SLUG . '&result=' . $result . '#draco-lock'));
        exit;
    }

    private static function formOpen(): void
    {
        echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '">';
        wp_nonce_field(self::ACTION);
        echo '<input type="hidden" name="action" value="' . esc_attr(self::ACTION) . '"><input type="hidden" name="do" value="lock">';
    }

    private static function renderLock(): void
    {
        echo '<div id="draco-lock"></div>';
        $on = AccountLock::active();
        Brand::card('shield', __('Accounts that can change the site', 'draco-insomnis'), __('Administrators, editors and shop managers only work once you approved them, so an account created by an attack cannot log in. If the site e-mail, its address, the default role or open registration change without you, they are all paused until you confirm from your e-mail.', 'draco-insomnis'), Brand::pill(Brand::stateLabel($on ? 'on' : 'off'), $on ? 'on' : 'off'));
        self::formOpen();
        Brand::toggle('lock_enabled', $on, __('Only approved accounts can change the site', 'draco-insomnis'), __('Administrators, editors and shop managers can log in, or connect through apps, only once you approve them below. Switching it on approves only you: the others are shut out at once until you do. Switching it off forgets every approval, and so does changing the security keys in wp-config.php; locked out, add define(\'DRACO_LOCK_OFF\', true);.', 'draco-insomnis'));
        echo '<input type="hidden" name="switch" value="1"><p style="margin-top:12px">';
        submit_button(__('Save', 'draco-insomnis'), 'primary', 'submit', false);
        echo '</p></form>';
        if ($on) {
            if (AccountLock::frozen() !== '') {
                Brand::notice('warning', __('Paused: a sensitive setting changed. The confirmation link was sent to the e-mail kept when the lock was switched on.', 'draco-insomnis'));
            }
            $owner = AccountLock::ownerEmail();
            /* translators: %s: e-mail address */
            echo '<p>' . esc_html(sprintf(__('Confirmations go to %s.', 'draco-insomnis'), $owner !== '' ? $owner : '—')) . '</p>';
            echo '<div class="draco-table-wrap"><table class="widefat striped"><thead><tr><th>' . esc_html__('Account', 'draco-insomnis') . '</th><th>' . esc_html__('Role', 'draco-insomnis') . '</th><th>' . esc_html__('State', 'draco-insomnis') . '</th><th></th></tr></thead><tbody>';
            foreach (get_users(['number' => 200, 'orderby' => 'ID']) as $user) {
                if (!$user instanceof \WP_User || !AccountLock::privileged($user)) {
                    continue;
                }
                $ok = AccountLock::approved($user);
                echo '<tr><td>' . esc_html($user->user_login . ' · ' . $user->user_email) . '</td><td>' . esc_html(implode(', ', $user->roles)) . '</td><td>'
                    . esc_html($ok ? __('Approved', 'draco-insomnis') : __('Waiting for approval', 'draco-insomnis')) . '</td><td>';
                if (!($ok && $user->ID === get_current_user_id())) {
                    self::formOpen();
                    echo '<input type="hidden" name="user" value="' . (int) $user->ID . '"><button class="button" name="' . ($ok ? 'revoke' : 'approve') . '" value="1"'
                        . ($ok ? Brand::ask(__('This account stops working at once, even if it is logged in now, until you approve it again. Its content and its roles stay. Withdraw approval?', 'draco-insomnis'), __('Withdraw approval', 'draco-insomnis')) : '') . '>' // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Brand::ask escapes
                        . esc_html($ok ? __('Withdraw approval', 'draco-insomnis') : __('Approve', 'draco-insomnis')) . '</button></form>';
                }
                echo '</td></tr>';
            }
            echo '</tbody></table></div>';
        }
        echo '<p class="description">' . esc_html__('Accounts created from the command line (WP-CLI) also wait for approval. Locked out? Add define(\'DRACO_LOCK_OFF\', true); to wp-config.php, log in, fix it and remove the line.', 'draco-insomnis') . '</p>';
        Brand::cardEnd();
    }

    public static function render(): void
    {
        $on = get_option(Mfa::OPTION_ENABLED, 'no') === 'yes';
        $who = (string) get_option(Mfa::OPTION_WHO, 'admins');
        $result = sanitize_key((string) ($_GET['result'] ?? '')); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- display only
        Brand::open(__('Two-step login', 'draco-insomnis'), __('After the right password, WordPress asks for a 6-digit code sent by e-mail. A stolen password alone is no longer enough to get in.', 'draco-insomnis'));
        if (defined('DRACO_LOCK_OFF') && DRACO_LOCK_OFF) {
            Brand::notice('warning', __('DRACO_LOCK_OFF is set in wp-config.php: accounts that can change the site are not checked. Remove that line once you are back in.', 'draco-insomnis'));
        }
        if ($result === 'lock_blocked') {
            Brand::notice('error', AccountLock::blocker());
        } elseif ($result === 'blocked') {
            Brand::notice('error', Mfa::blocker());
        } elseif ($result === 'cosign_blocked') {
            Brand::notice('error', __('Administrator co-sign was not switched on: there is no other administrator who could approve your logins. Create a second administrator, with their own e-mail, first.', 'draco-insomnis'), admin_url('user-new.php'), __('Add a user →', 'draco-insomnis'));
        } elseif ($result === 'ok') {
            Brand::toast(__('Changes saved.', 'draco-insomnis'));
        }
        if (defined('DRACO_MFA_OFF') && DRACO_MFA_OFF) {
            Brand::notice('warning', __('DRACO_MFA_OFF is set in wp-config.php: no codes are asked for. Remove that line once you are back in.', 'draco-insomnis'));
        }
        if (defined('DRACO_COSIGN_OFF') && DRACO_COSIGN_OFF) {
            Brand::notice('warning', __('DRACO_COSIGN_OFF is set in wp-config.php: a second administrator is not required to co-sign. Remove that line once you are back in.', 'draco-insomnis'));
        }
        $cosignOn = CoSign::active();
        echo '<div class="draco-grid">';
        Brand::card('lock', __('Settings', 'draco-insomnis'), '', Brand::pill(Brand::stateLabel($on ? 'on' : 'off'), $on ? 'on' : 'off'));
        echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '">';
        wp_nonce_field(self::ACTION);
        echo '<input type="hidden" name="action" value="' . esc_attr(self::ACTION) . '">';
        Brand::toggle('enabled', $on, __('Ask for a code by e-mail after the password', 'draco-insomnis'), __('After the right password, the people chosen below type a 6-digit code we e-mail them. If it does not arrive they cannot log in, so add a recovery e-mail first. Locked out? Add define(\'DRACO_MFA_OFF\', true); to wp-config.php.', 'draco-insomnis'));
        echo '<p class="draco-field__label" style="margin-top:10px">' . esc_html__('Who has to enter it:', 'draco-insomnis') . '</p>';
        Brand::modes('who', $who, [
            'admins' => [__('Administrators', 'draco-insomnis'), __('Accounts that can change the site\'s settings.', 'draco-insomnis'), 'admin-network'],
            'editors' => [__('Anyone who can write or edit content', 'draco-insomnis'), __('Also editors, authors, contributors and shop managers: anyone who can write posts.', 'draco-insomnis'), 'edit'],
            'all' => [__('Every user', 'draco-insomnis'), __('Also customers and subscribers: every login, the shop\'s included, asks for the e-mail code. More e-mails, and a customer whose code does not arrive cannot log in.', 'draco-insomnis'), 'groups'],
        ], 'draco-modes--stack');
        Brand::toggle('optional', Mfa::optional(), __('Everyone else can switch it on for themselves', 'draco-insomnis'), __('Customers, subscribers and anyone else not chosen above can add a passkey or set up the login app (Users → Passkeys and Users → Login app; with WooCommerce, from My account → Account details). From then on their login asks for it too.', 'draco-insomnis'));
        /* translators: %d: days */
        Brand::toggle('trust', get_option(Mfa::OPTION_TRUST, 'yes') === 'yes', sprintf(__('Offer "Trust this device for %d days"', 'draco-insomnis'), TrustedDevice::DAYS), __('After the code, people can tick «Trust this device» so that browser is not asked for the code again for that many days. The password is always asked, and so is co-sign approval if it is on. Switching this off makes everyone type the code at every login.', 'draco-insomnis'));
        Brand::toggle('passkey_login', PasskeyLogin::enabled(), __('Show «Log in with a passkey» on the login page', 'draco-insomnis'), __('People who added a passkey (Users → Passkeys) can log in with it alone: it checks their fingerprint, face or PIN, so it counts as both steps. Accounts that need a co-signature are asked for it right after the passkey.', 'draco-insomnis'));
        Brand::toggle('recovery_file', RecoveryFile::enabled(), __('Get back in by uploading a file to the server', 'draco-insomnis'), __('An approved administrator who lost every way in asks for a file on the login page, uploads it next to wp-config.php and gets 15 minutes to set up a new passkey. Everyone else is told by e-mail. Only someone who can already write files on the server can use it.', 'draco-insomnis'));
        Brand::toggle('stepup', get_option(StepUp::OPTION, 'yes') === 'yes', __('Confirm it is you before changing code', 'draco-insomnis'), __('Before someone installs, updates, activates, edits or deletes a plugin or theme, or gives someone rights to change the site, they confirm it is them: with a passkey, the login app or, if allowed below, an e-mail code. Works only while the e-mail code above is on. Automatic updates are not affected.', 'draco-insomnis'));
        echo '<p class="draco-inline"><label for="draco-stepup-minutes">' . esc_html__('Not asked again for', 'draco-insomnis') . '</label> <select id="draco-stepup-minutes" name="stepup_minutes">';
        foreach ([5, 10, 15] as $m) {
            /* translators: %d: minutes */
            echo '<option value="' . esc_attr((string) $m) . '"' . selected(StepUp::minutes(), $m, false) . '>' . esc_html(sprintf(__('%d minutes', 'draco-insomnis'), $m)) . '</option>';
        }
        echo '</select></p>';
        Brand::modes('stepup_nopasskey', StepUp::withoutPasskey(), [
            'email' => [__('Without a passkey: a code by e-mail', 'draco-insomnis'), __('For people with no passkey and no login app.', 'draco-insomnis'), 'email-alt'],
            'deny' => [__('Without a passkey: not allowed', 'draco-insomnis'), __('Until they add a passkey or the login app, they cannot install, update, activate, edit or delete plugins and themes from the dashboard. Automatic updates keep working.', 'draco-insomnis'), 'dismiss'],
        ]);
        Brand::toggle('cosign', get_option(CoSign::OPTION_ENABLED, 'no') === 'yes', __('Administrator co-sign', 'draco-insomnis'), __('Optional, for sites where two different people must agree. Every administrator\'s login also needs a second approval: another administrator types their username, password and login app code on the login screen, or approves a link sent to them by e-mail after confirming who they are with their passkey, or their password and login app code. Only administrators with a passkey or the login app added at least a day earlier can approve. Nobody approves their own login, and recovery e-mails do not approve. An administrator with nobody else to approve keeps their own two steps. Emergency exit: define(\'DRACO_COSIGN_OFF\', true); in wp-config.php.', 'draco-insomnis'));
        /* translators: %d: days */
        Brand::toggle('cosign_remember', get_option(CoSignMemory::OPTION, 'no') === 'yes', sprintf(__('Ask for the second approval once every %d days on each device', 'draco-insomnis'), CoSignMemory::DAYS), __('After a co-signed login, that browser is not asked for the approval again for that many days. Each login still needs the passkey, or the password and the code, even on a trusted device. A new password or e-mail, or switching this off, asks for the approval again. It needs the e-mail code above switched on.', 'draco-insomnis'));
        $cosigners = array_map(static fn (\WP_User $u): string => $u->user_login, CoSign::cosigners(get_current_user_id()));
        echo '<p class="description">' . esc_html($cosigners !== []
            /* translators: %s: usernames of the other administrators */
            ? sprintf(__('Your logins can be approved by another administrator (%s): on the login screen, or by a link sent to them.', 'draco-insomnis'), implode(', ', $cosigners))
            : __('There is no other administrator who could approve: co-sign does not apply to your logins, and you keep your own two steps.', 'draco-insomnis')) . '</p>';
        $weak = array_map(static fn (\WP_User $u): string => $u->user_login, array_values(array_filter(
            get_users(['role' => 'administrator', 'exclude' => [get_current_user_id()]]),
            static fn ($u): bool => $u instanceof \WP_User && !CoSign::strongFactor($u)
        )));
        if ($weak !== []) {
            /* translators: %s: usernames of administrators without a passkey or login app */
            echo '<p class="description">' . esc_html(sprintf(__('These administrators cannot approve now: they need a passkey or the login app added at least a day ago (the login app also stops counting for a day after a new password or e-mail): %s.', 'draco-insomnis'), implode(', ', $weak))) . '</p>';
        }
        if ($cosignOn) {
            echo '<p class="description">' . esc_html__('Accounts that sign in with application passwords (used by apps and integrations) cannot co-sign.', 'draco-insomnis') . '</p>';
            if (!CoSignMemory::enabled()) {
                echo '<p class="description">' . esc_html__('A trusted device skips only the e-mail code: the password and the co-signature are asked every time. A second administrator account used only for approving, with its own mailbox, works best.', 'draco-insomnis') . '</p>';
            }
        }
        echo '<p style="margin-top:12px">';
        submit_button(__('Save', 'draco-insomnis'), 'primary', 'submit', false);
        echo '</p></form>';
        Brand::cardEnd();

        echo '<div id="draco-passwords"></div>';
        $pwdOn = Passwords::minLength() > 0 || Passwords::checksBreaches();
        Brand::card('admin-network', __('Passwords', 'draco-insomnis'), __('Applied when someone chooses a password: profile, reset and WooCommerce sign-up. Existing passwords keep working.', 'draco-insomnis'), Brand::pill(Brand::stateLabel($pwdOn ? 'on' : 'off'), $pwdOn ? 'on' : 'off'));
        echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '">';
        wp_nonce_field(self::ACTION);
        echo '<input type="hidden" name="action" value="' . esc_attr(self::ACTION) . '"><input type="hidden" name="do" value="passwords">';
        echo '<div class="draco-field"><label for="draco-pwd-min">' . esc_html__('Minimum length', 'draco-insomnis') . '</label><select id="draco-pwd-min" name="pwd_min">';
        foreach ([0, 8, 10, 12, 14, 16] as $n) {
            /* translators: %d: number of characters */
            $label = $n === 0 ? __('No minimum (WordPress default)', 'draco-insomnis') : sprintf(__('%d characters', 'draco-insomnis'), $n) . ($n === 12 ? ' · ' . __('recommended', 'draco-insomnis') : '');
            echo '<option value="' . (int) $n . '"' . selected(Passwords::minLength(), $n, false) . '>' . esc_html($label) . '</option>';
        }
        echo '</select></div>';
        Brand::toggle('pwd_breached', Passwords::checksBreaches(), __('Refuse passwords that appear in known data breaches, and warn people who log in with one', 'draco-insomnis'), __('When someone chooses a password, Draco checks it against Have I Been Pwned, an outside list of passwords leaked from other sites. Only a short, unreadable fragment of it is sent, never the password. If the service does not answer in 3 seconds, the password is accepted.', 'draco-insomnis'));
        echo '<p style="margin-top:12px">';
        submit_button(__('Save', 'draco-insomnis'), 'primary', 'submit', false);
        echo '</p></form>';
        Brand::cardEnd();

        self::renderLock();

        Brand::card('lightbulb', __('Good to know', 'draco-insomnis'), '', '', 'info');
        echo '<ul class="draco-list">';
        foreach ([
            ['email-alt', __('It can only be switched on with Site mail (SMTP) working, and it switches itself off if that connection is forgotten: a code that never arrives would lock you out.', 'draco-insomnis')],
            ['clock', __('The code is only sent after the right password. It expires in 10 minutes and allows 5 tries; repeated failures block the address for 15 minutes.', 'draco-insomnis')],
            ['smartphone', __('Each person can also use an authenticator app on their phone (Users → Login app), with ten one-time backup codes. The e-mail code stays as the way back in, and an administrator can switch someone\'s app off from their profile.', 'draco-insomnis')],
            ['update', __('Changing the password or the e-mail of an account makes all its trusted devices ask for a code again.', 'draco-insomnis')],
            ['admin-appearance', __('Login boxes that work without reloading the page (some themes) cannot show the code step: those users are asked to log in from the normal login page.', 'draco-insomnis')],
            ['sos', __('If you are ever locked out, add define(\'DRACO_MFA_OFF\', true); to wp-config.php, log in, fix the problem and remove the line. Only someone with access to the server can do this, unlike a "skip" button.', 'draco-insomnis')],
        ] as [$icon, $item]) {
            echo '<li><span class="dashicons dashicons-' . esc_attr($icon) . '" aria-hidden="true"></span>' . esc_html($item) . '</li>';
        }
        echo '</ul>';
        Brand::cardEnd();
        echo '</div>';
        Brand::close();
    }
}
