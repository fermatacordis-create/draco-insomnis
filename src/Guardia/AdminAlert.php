<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

defined('ABSPATH') || exit;

/**
 * An e-mail at once when an account becomes an administrator (docs/adr/0011), instead of at the next
 * scan, up to 12 hours later. An intruder's first step to stay is usually an administrator of their own.
 *
 * It listens to WordPress giving a role (set_user_role, add_user_role) and to super admins on
 * multisite. The e-mail goes to the same addresses as Guardia's scan e-mails, under the same switch, at
 * most once per account in 10 minutes and 20 a day. It changes nothing: the account is listed in
 * Integrity, where its rights can be removed.
 */
final class AdminAlert
{
    private const PER_DAY = 20;

    public static function register(): void
    {
        add_action('set_user_role', [self::class, 'onSetRole'], 10, 3);
        add_action('add_user_role', [self::class, 'onAddRole'], 10, 2);
        add_action('granted_super_admin', [self::class, 'onSuperAdmin']);
    }

    /** @param list<string>|mixed $old */
    public static function onSetRole(int $userId, string $role, $old = []): void
    {
        if ($role === 'administrator' && !in_array('administrator', (array) $old, true)) {
            self::tell($userId, 'administrator');
        }
    }

    public static function onAddRole(int $userId, string $role): void
    {
        if ($role === 'administrator') {
            self::tell($userId, 'administrator');
        }
    }

    public static function onSuperAdmin(int $userId): void
    {
        self::tell($userId, 'super admin');
    }

    /** Pure: who made the change, for the e-mail. */
    public static function byWhom(int $actor, string $actorLogin, bool $cli, bool $cron): string
    {
        if ($actor > 0) {
            /* translators: %s: user name */
            return sprintf(__('by %s, logged in', 'draco-insomnis'), $actorLogin);
        }
        if ($cli) {
            return __('from the server\'s command line (WP-CLI), with nobody logged in', 'draco-insomnis');
        }

        return $cron ? __('by a scheduled task, with nobody logged in', 'draco-insomnis') : __('with nobody logged in (code running on the site, or an import)', 'draco-insomnis');
    }

    private static function tell(int $userId, string $what): void
    {
        $user = get_userdata($userId);
        if (!$user instanceof \WP_User || !Alerts::enabled() || get_transient('draco_guardia_newadmin_' . $userId) !== false) {
            return;
        }
        set_transient('draco_guardia_newadmin_' . $userId, 1, 10 * MINUTE_IN_SECONDS);
        $actor = wp_get_current_user();
        $by = self::byWhom((int) $actor->ID, (string) $actor->user_login, defined('WP_CLI') && WP_CLI, wp_doing_cron());
        $ip = (int) $actor->ID > 0 || !(defined('WP_CLI') && WP_CLI) ? \DracoInsomnis\Shield\Guard::clientIp() : '';
        \DracoInsomnis\Shield\Store::ensureTables();
        \DracoInsomnis\Shield\Store::log($ip !== '' ? $ip : '0.0.0.0', $ip !== '' ? $ip : '0.0.0.0', 'guardia:new_admin', ['score' => 0, 'verdict' => 'human', 'reasons' => ['guardia']], '', [
            'user' => (string) $user->user_login, 'role' => $what, 'by' => (int) $actor->ID,
        ]);
        if (\DracoInsomnis\Shield\Store::bump('draco_guardia_newadmin_mail_' . gmdate('Ymd'), DAY_IN_SECONDS) > self::PER_DAY) {
            return;
        }
        $site = wp_specialchars_decode((string) get_bloginfo('name'), ENT_QUOTES);
        $title = __('A new administrator', 'draco-insomnis');
        /* translators: 1: user name, 2: e-mail, 3: site name, 4: role, 5: who did it */
        $intro = sprintf(__('%1$s (%2$s) became %4$s of %3$s just now, %5$s.', 'draco-insomnis'), (string) $user->user_login, (string) $user->user_email, $site, $what, $by);
        $lines = [
            /* translators: %s: date and time (UTC) */
            sprintf(__('When: %s UTC', 'draco-insomnis'), gmdate('Y-m-d H:i:s')),
            /* translators: %s: date and time */
            sprintf(__('Account created: %s', 'draco-insomnis'), (string) $user->user_registered),
        ];
        if ($ip !== '') {
            /* translators: %s: IP address */
            $lines[] = sprintf(__('From the address: %s', 'draco-insomnis'), $ip);
        }
        $tail = __('If you or another administrator did this, there is nothing to do. If not, open Integrity and remove its administrator rights: its posts and login stay, and its roles are kept so they can be given back. Then change your password.', 'draco-insomnis');
        $url = admin_url('admin.php?page=' . Admin::SLUG);
        $plain = $intro . "\n\n" . implode("\n", $lines) . "\n\n" . $tail . "\n\n" . $url;
        foreach (Alerts::recipients() as $email) {
            \DracoInsomnis\Mail\Template::send($email, sprintf('[%s] %s', $site, $title), $plain, $title, array_merge([$intro], $lines), [
                'tone' => 'orange', 'url' => $url, 'button' => __('Open Integrity', 'draco-insomnis'), 'after' => [$tail],
            ]);
        }
    }
}
