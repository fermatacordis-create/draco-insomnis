<?php

declare(strict_types=1);

namespace DracoInsomnis\Firewall;

use DracoInsomnis\Core\EarlyGuard;
use DracoInsomnis\Core\Firewall;
use DracoInsomnis\Core\Request;
use DracoInsomnis\Plugin;
use DracoInsomnis\Shield\Store;
use DracoInsomnis\WpHost;

defined('ABSPATH') || exit;

/**
 * Early protection (off by default): the firewall rules and the block list run through PHP's
 * auto_prepend_file, before WordPress and its plugins load. Without it the firewall starts when plugins
 * load (plugins_loaded, priority 1), and a plugin that does its work as soon as its file is read is
 * already past that point.
 *
 * Switching it on writes a small file in the site's root (the stub PHP loads), the configuration in the
 * media folder, and a marked section in .htaccess (Apache with mod_php, LiteSpeed) or .user.ini (PHP-FPM).
 * Every write is checked: the home page must still answer, and a signed probe must reach the guard.
 * Anything else puts the file back as it was. Switching it off (or deactivating Draco) removes the section;
 * the stub stays, because PHP-FPM may keep reading the old .user.ini for some minutes and a missing
 * prepend file would stop every request. The stub does nothing once the guard is gone.
 */
final class Early
{
    public const OPTION = 'draco_early';
    public const OPTION_STATUS = 'draco_early_status';
    public const HOOK_VERIFY = 'draco_early_verify';
    public const STUB = 'draco-insomnis-early.php';

    public const OK = 'ok';
    public const OFF = 'off';
    public const PENDING = 'pending';
    public const NO_WRITE = 'no_write';
    public const NOT_SUPPORTED = 'not_supported';
    public const OTHER_PREPEND = 'other_prepend';
    public const NOT_EFFECTIVE = 'not_effective';
    public const SITE_DOWN = 'site_down';

    /** Options whose change must reach the guard's configuration at once. */
    private const WATCHED = [Waf::OPTION_ENABLED, Waf::OPTION_MODE, Plugin::OPTION_ADMIN_IPS, 'draco_proxy_header', 'draco_trusted_proxies'];

    public static function register(): void
    {
        add_action(self::HOOK_VERIFY, [self::class, 'verify']);
        add_action(Plugin::HOOK_CLEANUP, [self::class, 'refresh']);
        add_action('init', [self::class, 'import'], 1);
        foreach (self::WATCHED as $option) {
            add_action('update_option_' . $option, [self::class, 'refresh'], 10, 0);
            add_action('add_option_' . $option, [self::class, 'refresh'], 10, 0);
        }
        add_action('draco_insomnis_block_list_changed', [self::class, 'refresh']);
    }

    public static function enabled(): bool
    {
        return get_option(self::OPTION, 'no') === 'yes';
    }

    /** @return array{state: string, kind: string, at: string} */
    public static function status(): array
    {
        $s = get_option(self::OPTION_STATUS, []);
        $s = is_array($s) ? $s : [];

        return ['state' => (string) ($s['state'] ?? self::OFF), 'kind' => (string) ($s['kind'] ?? ''), 'at' => (string) ($s['at'] ?? '')];
    }

    /** True when PHP in this very request was started through Draco's stub. */
    public static function running(): bool
    {
        return defined('DRACO_INSOMNIS_EARLY_RAN');
    }

    public static function kind(): string
    {
        return EarlyGuard::kind(PHP_SAPI, (string) ini_get('user_ini.filename'));
    }

    public static function stubFile(): string
    {
        return ABSPATH . self::STUB;
    }

    public static function dir(): string
    {
        $up = wp_upload_dir(null, false);

        return trailingslashit((string) $up['basedir']) . 'draco-insomnis';
    }

    public static function configFile(): string
    {
        return self::dir() . '/early-config.php';
    }

    public static function logFile(): string
    {
        return self::dir() . '/early-events.log';
    }

    private static function serverFile(string $kind): string
    {
        return ABSPATH . ($kind === 'htaccess' ? '.htaccess' : (string) ini_get('user_ini.filename'));
    }

    public static function set(bool $on): string
    {
        update_option(self::OPTION, $on ? 'yes' : 'no', true);
        wp_clear_scheduled_hook(self::HOOK_VERIFY);

        return $on ? self::apply() : self::remove();
    }

    public static function apply(): string
    {
        $kind = self::kind();
        if ($kind === '') {
            return self::remember(self::NOT_SUPPORTED, '');
        }
        $current = (string) ini_get('auto_prepend_file');
        if ($current !== '' && realpath($current) !== realpath(self::stubFile())) {
            return self::remember(self::OTHER_PREPEND, $kind);
        }
        $file = self::serverFile($kind);
        $existed = is_file($file);
        $before = $existed ? (string) file_get_contents($file) : '';
        if (EarlyGuard::otherPrepend($before)) {
            return self::remember(self::OTHER_PREPEND, $kind);
        }
        if (!self::refresh() || !self::writeStub()) {
            return self::remember(self::NO_WRITE, $kind);
        }
        if (($existed && !wp_is_writable($file)) || (!$existed && !wp_is_writable(ABSPATH))) {
            return self::remember(self::NO_WRITE, $kind);
        }
        $want = EarlyGuard::apply($before, $kind, self::stubFile());
        if ($want !== $before && !self::write($file, $want)) {
            return self::remember(self::NO_WRITE, $kind);
        }
        $home = self::code(home_url('/'));
        if ($home === 0 || $home >= 500) {
            self::restore($file, $before, $existed);

            return self::remember(self::SITE_DOWN, $kind);
        }
        if (self::probe(5)) {
            return self::remember(self::OK, $kind);
        }
        if ($kind === 'user_ini') {
            // PHP-FPM reads .user.ini again only every user_ini.cache_ttl seconds (300 by default).
            wp_schedule_single_event(time() + max(60, (int) ini_get('user_ini.cache_ttl')) + 60, self::HOOK_VERIFY);

            return self::remember(self::PENDING, $kind);
        }
        self::restore($file, $before, $existed);

        return self::remember(self::NOT_EFFECTIVE, $kind);
    }

    /** After PHP-FPM's wait: still not running means the server ignores .user.ini; take the line out. */
    public static function verify(): void
    {
        if (!self::enabled() || self::status()['state'] !== self::PENDING) {
            return;
        }
        if (self::probe(3)) {
            self::remember(self::OK, 'user_ini');

            return;
        }
        self::strip('user_ini');
        self::remember(self::NOT_EFFECTIVE, 'user_ini');
    }

    public static function remove(): string
    {
        // The kind stays in the status: uninstall.php reads it to decide whether the stub may go (see there).
        $was = self::status()['kind'];
        foreach (['htaccess', 'user_ini'] as $kind) {
            if ($kind === 'user_ini' && (string) ini_get('user_ini.filename') === '') {
                continue;
            }
            self::strip($kind);
        }
        wp_delete_file(self::configFile());

        return self::remember(self::OFF, $was);
    }

    private static function strip(string $kind): void
    {
        $file = self::serverFile($kind);
        if (!is_file($file) || !wp_is_writable($file)) {
            return;
        }
        $before = (string) file_get_contents($file);
        if (EarlyGuard::has($before)) {
            self::write($file, ltrim(EarlyGuard::strip($before), "\r\n"));
        }
    }

    /**
     * Writes what the guard needs: the firewall's mode, the addresses administrators used, the active
     * block list (addresses and ranges), the proxy settings, the block page's texts in the site's language,
     * and an expiry three days away (refreshed daily), so a Draco that is no longer running goes quiet.
     */
    public static function refresh(): bool
    {
        if (!self::enabled()) {
            return true;
        }
        $old = is_file(self::configFile()) ? include self::configFile() : [];
        $probe = is_array($old) && is_string($old['probe'] ?? null) && strlen($old['probe']) === 32 ? $old['probe'] : wp_generate_password(32, false, false);
        WpHost::earlyTranslations();
        $config = [
            'mode' => Waf::active() ? (Waf::blocking() ? 'block' : 'log') : 'off',
            'admin_ips' => array_values(array_map('strval', (array) get_option(Plugin::OPTION_ADMIN_IPS, []))),
            'blocked' => array_values(array_merge(Store::activeValues('ip'), Store::activeValues('net'))),
            'proxy_header' => (string) get_option('draco_proxy_header', ''),
            'trusted_proxies' => (string) get_option('draco_trusted_proxies', ''),
            'login_cookie' => defined('LOGGED_IN_COOKIE') ? (string) LOGGED_IN_COOKIE : 'wordpress_logged_in_',
            'probe' => $probe,
            'expires' => time() + EarlyGuard::EXPIRES_AFTER,
            'texts' => [
                'title' => __('Request blocked', 'draco-insomnis'),
                'text' => __('This request was stopped for security reasons.', 'draco-insomnis'),
            ],
        ] + Bots::earlyConfig();
        if (!wp_mkdir_p(self::dir())) {
            return false;
        }

        return self::write(self::configFile(), EarlyGuard::configPhp($config), true);
    }

    /**
     * What the guard refused or noted, into the firewall's list and its automatic block (five attacks in
     * ten minutes), as if the normal firewall had seen it. One file rename per batch, so two requests never
     * import the same lines.
     */
    public static function import(): void
    {
        // The emergency switch in wp-config.php must stop the guard at once, and the guard runs before
        // wp-config.php is read: without its configuration file it lets every request through.
        if (defined('DRACO_WAF_OFF') && DRACO_WAF_OFF && is_file(self::configFile())) {
            wp_delete_file(self::configFile());
        }
        $log = self::logFile();
        if (!is_file($log) || filesize($log) === 0) {
            return;
        }
        $work = $log . '.' . wp_generate_password(8, false, false);
        if (!@rename($log, $work)) { // phpcs:ignore WordPress.PHP.NoSilencedErrors,WordPress.WP.AlternativeFunctions.rename_rename -- another request took it first
            return;
        }
        $lines = (array) file($work, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        wp_delete_file($work);
        foreach (array_slice($lines, 0, 2000) as $line) {
            $e = EarlyGuard::parseLine((string) $line);
            if ($e === null || $e['rule'] === 'blocked') {
                continue; // 'blocked': already on the block list, nothing to count
            }
            // The visitor's address as the guard worked it out (behind Cloudflare, not the proxy's).
            $request = new Request($e['method'] ?: 'GET', $e['path'], $e['query'], [], [], $e['ua'], $e['ua'], $e['ip']);
            (new Firewall(WpHost::get(), $e['action'] === 'block'))->record($request, $e['rule']);
        }
    }

    /** A signed request that only the guard answers (204 and a header). */
    private static function probe(int $tries): bool
    {
        $config = is_file(self::configFile()) ? include self::configFile() : [];
        $token = is_array($config) ? (string) ($config['probe'] ?? '') : '';
        if ($token === '') {
            return false;
        }
        for ($i = 0; $i < $tries; $i++) {
            if ($i > 0) {
                sleep(1);
            }
            $res = wp_remote_get(add_query_arg([EarlyGuard::PROBE_PARAM => $token, 'r' => (string) wp_rand()], home_url('/')), ['timeout' => 10, 'redirection' => 0, 'sslverify' => false]);
            if (!is_wp_error($res) && (int) wp_remote_retrieve_response_code($res) === 204 && wp_remote_retrieve_header($res, EarlyGuard::PROBE_HEADER) === 'on') {
                return true;
            }
        }

        return false;
    }

    private static function code(string $url): int
    {
        $res = wp_remote_get(add_query_arg('draco', (string) wp_rand(), $url), ['timeout' => 15, 'redirection' => 0, 'sslverify' => false]);

        return is_wp_error($res) ? 0 : (int) wp_remote_retrieve_response_code($res);
    }

    private static function writeStub(): bool
    {
        $want = EarlyGuard::stub(DRACO_INSOMNIS_DIR . 'src/Core/EarlyRun.php', self::configFile());
        if (is_file(self::stubFile()) && (string) file_get_contents(self::stubFile()) === $want) {
            return true;
        }

        return self::write(self::stubFile(), $want);
    }

    private static function restore(string $file, string $before, bool $existed): void
    {
        if ($existed) {
            self::write($file, $before);
        } else {
            wp_delete_file($file);
        }
    }

    private static function write(string $file, string $text, bool $atomic = false): bool
    {
        if ($atomic) {
            $tmp = $file . '.' . wp_generate_password(8, false, false);
            if (file_put_contents($tmp, $text, LOCK_EX) === false) { // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- the guard reads it before WordPress loads
                return false;
            }
            $done = rename($tmp, $file); // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- atomic replace: the guard never reads half a file
            if ($done && function_exists('opcache_invalidate')) {
                opcache_invalidate($file, true);
            }

            return $done;
        }

        return file_put_contents($file, $text, LOCK_EX) !== false; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents, PluginCheck.CodeAnalysis.WriteFile.ABSPATHDetected -- the stub and Draco's own section of .htaccess / .user.ini in the site's root
    }

    private static function remember(string $state, string $kind): string
    {
        update_option(self::OPTION_STATUS, ['state' => $state, 'kind' => $kind, 'at' => gmdate('Y-m-d H:i')], false);

        return $state;
    }
}
