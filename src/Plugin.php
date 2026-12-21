<?php

declare(strict_types=1);

namespace DracoInsomnis;

use DracoInsomnis\Admin\Brand;
use DracoInsomnis\AntiCopy\Admin as AntiCopyAdmin;
use DracoInsomnis\Firewall\Admin as FirewallAdmin;
use DracoInsomnis\Gate\Gate;
use DracoInsomnis\Login\Admin as LoginAdmin;
use DracoInsomnis\Login\Mfa;
use DracoInsomnis\Mail\Admin as MailAdmin;
use DracoInsomnis\Mail\Transport;
use DracoInsomnis\Shield\Admin;
use DracoInsomnis\Shield\Guard;
use DracoInsomnis\Shield\Store;

defined('ABSPATH') || exit;

final class Plugin
{
    public const OPTION_SHIELD = 'draco_shield_enabled';
    public const OPTION_ADMIN_IPS = 'draco_admin_ips';
    public const OPTION_SECRET = 'draco_secret';
    public const HOOK_CLEANUP = 'draco_cleanup';
    private static bool $booted = false;

    public static function boot(): void
    {
        if (self::$booted) {
            return;
        }
        self::$booted = true;
        Store::ensureTables();
        Defaults::maybeSave();
        Brand::register();
        Admin::register();
        MailAdmin::register();
        Transport::register();
        Gate::boot();
        \DracoInsomnis\Gate\LinkCheck::register();
        LoginAdmin::register();
        FirewallAdmin::register();
        \DracoInsomnis\Firewall\GeoFilter::register();
        \DracoInsomnis\Firewall\Early::register();
        \DracoInsomnis\Firewall\Bots::register();
        \DracoInsomnis\Firewall\Headers::register();
        \DracoInsomnis\Firewall\Versions::register();
        \DracoInsomnis\Firewall\SecurityTxt::register();
        \DracoInsomnis\Firewall\PluginShield::register();
        \DracoInsomnis\Login\Passwords::register();
        AntiCopyAdmin::register();
        \DracoInsomnis\Guardia\Admin::register();
        Mfa::boot();
        \DracoInsomnis\Login\CoSign::boot();
        \DracoInsomnis\Login\AccountLock::boot();
        \DracoInsomnis\Login\RecoveryFile::register();
        \DracoInsomnis\Login\StepUp::register();
        \DracoInsomnis\Guardia\Changes::register();
        \DracoInsomnis\Admin\StrictMode::register();
        add_action(self::HOOK_CLEANUP, [Store::class, 'cleanup']);
        add_action('admin_init', [self::class, 'rememberAdminIp']);
        // When another plugin bundles Draco, the activation hook never runs: schedule here too.
        add_action('init', [self::class, 'schedule']);
        if (get_option(self::OPTION_SHIELD, 'no') === 'yes') {
            Guard::register();
        }
    }

    public static function schedule(): void
    {
        if (!wp_next_scheduled(self::HOOK_CLEANUP)) {
            wp_schedule_event(time() + 900, 'daily', self::HOOK_CLEANUP);
        }
    }

    /** True when Draco runs inside another plugin (OPNV-WP) instead of as its own plugin. */
    public static function bundled(): bool
    {
        return defined('DRACO_INSOMNIS_BUNDLED') && DRACO_INSOMNIS_BUNDLED;
    }

    public static function activate(): void
    {
        self::secret();
        Store::ensureTables();
        Defaults::save();
        if (\DracoInsomnis\Firewall\Early::enabled()) {
            \DracoInsomnis\Firewall\Early::apply();
        }
        if (!wp_next_scheduled(self::HOOK_CLEANUP)) {
            wp_schedule_event(time() + 900, 'daily', self::HOOK_CLEANUP);
        }
    }

    public static function deactivate(): void
    {
        wp_clear_scheduled_hook(self::HOOK_CLEANUP);
        wp_clear_scheduled_hook(Gate::HOOK_CLEANUP);
        wp_clear_scheduled_hook(\DracoInsomnis\Firewall\Bots::HOOK_REFRESH);
        \DracoInsomnis\Guardia\Scanner::unschedule();
        wp_clear_scheduled_hook(\DracoInsomnis\Guardia\Advisories\Advisories::HOOK);
        // The media folder's section stays while Draco is switched off, like Guardia's blocks; uninstalling removes it.
        wp_clear_scheduled_hook(\DracoInsomnis\Guardia\UploadsGuard::HOOK);
        wp_clear_scheduled_hook(\DracoInsomnis\Guardia\UploadsWatch::HOOK);
        wp_clear_scheduled_hook(\DracoInsomnis\Guardia\PqcCheck::HOOK);
        wp_clear_scheduled_hook(\DracoInsomnis\Guardia\Changes::HOOK);
        // Early protection leaves the server's files with Draco (the stub stays: see Firewall\Early).
        wp_clear_scheduled_hook(\DracoInsomnis\Firewall\Early::HOOK_VERIFY);
        if (\DracoInsomnis\Firewall\Early::enabled()) {
            \DracoInsomnis\Firewall\Early::remove();
        }
    }

    /**
     * Per-site secret. It signs the page stamp and picks this site's field names, so knowing the
     * plugin's source code does not tell a bot what to send.
     */
    public static function secret(): string
    {
        $secret = (string) get_option(self::OPTION_SECRET, '');
        if (strlen($secret) !== 64) {
            $secret = bin2hex(random_bytes(32));
            update_option(self::OPTION_SECRET, $secret, true);
        }

        return $secret;
    }

    /** The automatic block never touches the last addresses an administrator worked from. */
    public static function rememberAdminIp(): void
    {
        if (!current_user_can('manage_options')) {
            return;
        }
        $ip = Guard::clientIp();
        $list = (array) get_option(self::OPTION_ADMIN_IPS, []);
        if (($list[0] ?? null) === $ip) {
            return;
        }
        update_option(self::OPTION_ADMIN_IPS, array_slice(array_values(array_unique(array_merge([$ip], $list))), 0, 10), true);
    }
}
