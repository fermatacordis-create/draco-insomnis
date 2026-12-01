<?php

declare(strict_types=1);

namespace DracoInsomnis\Firewall;

use DracoInsomnis\Core\Firewall;
use DracoInsomnis\Guardia\Advisories\Advisories;
use DracoInsomnis\Guardia\Alerts;
use DracoInsomnis\Input;
use DracoInsomnis\Mail\Template;
use DracoInsomnis\Shield\Guard;
use DracoInsomnis\Shield\Store;
use DracoInsomnis\WpHost;

defined('ABSPATH') || exit;

/**
 * Plugin shield (docs/adr/0010): while an active plugin has a known vulnerability that works without
 * logging in, visitors who are not logged in cannot reach its entry points — its AJAX and admin-post
 * actions, its REST routes and, in block mode, its PHP files opened straight from the web. Critical and
 * high block, medium only records; the owner can change it per plugin. It lifts when the plugin is
 * updated to the fixed version or switched off.
 */
// phpcs:disable WordPress.WP.AlternativeFunctions -- the shield's .htaccess in the plugin's own folder and its probe file: WP_Filesystem may need credentials, and this must work from cron.
final class PluginShield
{
    public const OPTION_ENABLED = 'draco_vpatch_enabled';
    public const OPTION_LIST = 'draco_vpatch_list';
    public const OPTION_MODES = 'draco_vpatch_modes';
    public const BLOCK = 'block';
    public const LOG = 'log';
    public const OFF = 'off';
    public const HOOK = 'draco_vpatch_rebuild';
    private const BEGIN = '# BEGIN Draco Insomnis plugin shield';
    private const END = '# END Draco Insomnis plugin shield';
    private const CHECKS = 6;

    public static function register(): void
    {
        add_action('admin_init', [self::class, 'atAdminInit'], 0);
        add_filter('rest_request_before_callbacks', [self::class, 'atRest'], 0, 3);
        add_action('upgrader_process_complete', [self::class, 'later'], 20, 0);
        add_action('deactivated_plugin', [self::class, 'later'], 20, 0);
        add_action('activated_plugin', [self::class, 'later'], 20, 0);
        add_action(self::HOOK, [self::class, 'rebuild']);
    }

    public static function enabled(): bool
    {
        return get_option(self::OPTION_ENABLED, 'yes') === 'yes' && Advisories::enabled();
    }

    /** After an update or a switch: rebuild in a moment (the new version's files are in place by then). */
    public static function later(): void
    {
        if (!wp_next_scheduled(self::HOOK)) {
            wp_schedule_single_event(time() + 30, self::HOOK);
        }
    }

    // Which plugins, and how

    /**
     * The shielded plugins from the findings of «Known vulnerabilities». Pure: tested without WordPress.
     *
     * @param list<array<string, mixed>>                                  $findings Advisories::result()['items']
     * @param array<string, array{version: string, active: bool}>       $plugins  installed plugins now, by slug
     * @param array<string, array{mode: string, version: string}>       $owner    the owner's choices
     * @return array<string, array{mode: string, auto: string, version: string, severity: string, title: string, cve: string, fixed: string, chosen: bool}>
     */
    public static function choose(array $findings, array $plugins, array $owner): array
    {
        $rank = ['critical' => 3, 'high' => 2, 'medium' => 1];
        $out = [];
        foreach ($findings as $f) {
            $slug = (string) ($f['slug'] ?? '');
            if (($f['type'] ?? '') !== 'plugin' || !(bool) ($f['unauth'] ?? false) || !isset($plugins[$slug]) || !$plugins[$slug]['active']) {
                continue;
            }
            // Updated since the check: shielded only while the installed version is still the one found.
            if ((string) $plugins[$slug]['version'] !== (string) ($f['version'] ?? '')) {
                continue;
            }
            $sev = (string) ($f['severity'] ?? '');
            if (!isset($rank[$sev])) {
                continue;
            }
            if (isset($out[$slug]) && $rank[$out[$slug]['severity']] >= $rank[$sev]) {
                continue;
            }
            $out[$slug] = [
                'mode' => '',
                'auto' => $rank[$sev] >= 2 ? self::BLOCK : self::LOG,
                'version' => (string) $plugins[$slug]['version'],
                'severity' => $sev,
                'title' => mb_substr((string) ($f['title'] ?? ''), 0, 200),
                'cve' => implode(', ', array_map('strval', (array) ($f['cve'] ?? []))),
                'fixed' => (string) ($f['fixed'] ?? ''),
                'chosen' => false,
            ];
        }
        foreach ($out as $slug => &$s) {
            $c = $owner[$slug] ?? null;
            // The owner's choice holds for the version it was made on.
            if (is_array($c) && in_array($c['mode'] ?? '', [self::BLOCK, self::LOG, self::OFF], true) && (string) ($c['version'] ?? '') === $s['version']) {
                $s['mode'] = (string) $c['mode'];
                $s['chosen'] = true;
            } else {
                $s['mode'] = $s['auto'];
            }
        }
        unset($s);
        ksort($out);

        return $out;
    }

    /** @return array<string, array<string, mixed>> */
    public static function shielded(): array
    {
        $list = get_option(self::OPTION_LIST, []);

        return is_array($list) ? $list : [];
    }

    /** The mode for one plugin now: block, log or '' (not shielded). */
    public static function modeOf(string $slug): string
    {
        $s = self::shielded()[$slug] ?? null;

        return is_array($s) && in_array($s['mode'] ?? '', [self::BLOCK, self::LOG], true) ? (string) $s['mode'] : '';
    }

    /** Rebuilds the list from the last check and the plugins installed now; writes or removes folder rules. */
    public static function rebuild(): void
    {
        $before = self::shielded();
        if (!self::enabled()) {
            foreach (array_keys($before) as $slug) {
                self::clearFolder((string) $slug);
            }
            update_option(self::OPTION_LIST, [], true);

            return;
        }
        if (!function_exists('get_plugins')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }
        $active = (array) get_option('active_plugins', []);
        $plugins = [];
        foreach (get_plugins() as $file => $data) {
            $slug = sanitize_key(str_contains($file, '/') ? dirname($file) : basename($file, '.php'));
            $plugins[$slug] = ['version' => (string) ($data['Version'] ?? ''), 'active' => in_array($file, $active, true), 'file' => (string) $file];
        }
        $res = Advisories::result();
        $owner = get_option(self::OPTION_MODES, []);
        $now = self::choose(is_array($res) ? (array) ($res['items'] ?? []) : [], $plugins, is_array($owner) ? $owner : []);
        $started = [];
        foreach ($now as $slug => &$s) {
            $s['since'] = (int) ($before[$slug]['since'] ?? time());
            $s['folder'] = '';
            $dir = str_contains($plugins[$slug]['file'], '/');
            if ($s['mode'] === self::BLOCK && $dir) {
                $s['folder'] = self::guardFolder($slug);
            } else {
                self::clearFolder($slug);
            }
            if (($before[$slug]['mode'] ?? '') !== $s['mode']) {
                self::record('vpatch:on', $slug, $s['mode'], $s['cve'] !== '' ? $s['cve'] : $s['title']);
                if ($s['mode'] === self::BLOCK) {
                    $started[$slug] = $s;
                }
            }
        }
        unset($s);
        foreach ($before as $slug => $s) {
            if (!isset($now[$slug])) {
                self::clearFolder((string) $slug);
                self::record('vpatch:off', (string) $slug, 'off', '');
            }
        }
        update_option(self::OPTION_LIST, $now, true);
        if ($started !== []) {
            self::tell($started);
        }
    }

    /** The owner's choice for one plugin (block, log, off, or '' to go back to automatic). */
    public static function setMode(string $slug, string $mode): bool
    {
        $list = self::shielded();
        if (!isset($list[$slug])) {
            return false;
        }
        $owner = get_option(self::OPTION_MODES, []);
        $owner = is_array($owner) ? $owner : [];
        if (in_array($mode, [self::BLOCK, self::LOG, self::OFF], true)) {
            $owner[$slug] = ['mode' => $mode, 'version' => (string) $list[$slug]['version']];
        } else {
            unset($owner[$slug]);
        }
        update_option(self::OPTION_MODES, $owner, false);
        self::rebuild();

        return true;
    }

    // Whose callback is it

    /** The plugin folder (slug) a callback's code is in, or ''. */
    public static function ownerOf($callback, string $pluginDir): string
    {
        try {
            if (is_string($callback) && str_contains($callback, '::')) {
                $callback = explode('::', $callback, 2);
            }
            if (is_array($callback) && count($callback) === 2) {
                $ref = new \ReflectionMethod(is_object($callback[0]) ? $callback[0] : (string) $callback[0], (string) $callback[1]);
            } elseif ($callback instanceof \Closure || (is_string($callback) && function_exists($callback))) {
                $ref = new \ReflectionFunction($callback);
            } elseif (is_object($callback) && method_exists($callback, '__invoke')) {
                $ref = new \ReflectionMethod($callback, '__invoke');
            } else {
                return '';
            }
        } catch (\ReflectionException $e) {
            return '';
        }
        $file = (string) $ref->getFileName();
        $dir = rtrim(wp_normalize_path($pluginDir), '/') . '/';
        $file = wp_normalize_path($file);
        if ($file === '' || !str_starts_with($file, $dir)) {
            return '';
        }
        $rest = substr($file, strlen($dir));

        return sanitize_key(str_contains($rest, '/') ? strstr($rest, '/', true) : basename($rest, '.php'));
    }

    /** @return list<string> the plugins (slugs) whose code runs on $hook */
    private static function ownersOn(string $hook): array
    {
        global $wp_filter;
        if (!isset($wp_filter[$hook]) || !($wp_filter[$hook] instanceof \WP_Hook)) {
            return [];
        }
        $out = [];
        foreach ($wp_filter[$hook]->callbacks as $callbacks) {
            foreach ($callbacks as $cb) {
                $slug = self::ownerOf($cb['function'] ?? null, WP_PLUGIN_DIR);
                if ($slug !== '') {
                    $out[$slug] = true;
                }
            }
        }

        return array_keys($out);
    }

    // At the door

    private static function exempt(): bool
    {
        if ((defined('WP_CLI') && WP_CLI) || wp_doing_cron() || is_user_logged_in() || !self::enabled() || self::shielded() === []) {
            return true;
        }

        return (new Firewall(WpHost::get(), true))->exempt(WpHost::request());
    }

    /** admin-ajax.php and admin-post.php: a visitor's action that runs a shielded plugin's code. */
    public static function atAdminInit(): void
    {
        $post = str_ends_with((string) wp_parse_url(Input::server('SCRIPT_NAME'), PHP_URL_PATH), '/admin-post.php');
        if ((!wp_doing_ajax() && !$post) || self::exempt()) {
            return;
        }
        $action = sanitize_key(Input::post('action') !== '' ? Input::post('action') : Input::get('action'));
        if ($action === '') {
            return;
        }
        $hook = ($post ? 'admin_post_nopriv_' : 'wp_ajax_nopriv_') . $action;
        foreach (self::ownersOn($hook) as $slug) {
            $mode = self::modeOf($slug);
            if ($mode !== '') {
                self::stop($slug, $mode, $post ? 'post' : 'ajax', $action);
            }
        }
    }

    /**
     * A visitor's REST request to a route whose callback is in a shielded plugin.
     *
     * @param mixed $response
     * @param array<string, mixed> $handler
     * @return mixed
     */
    public static function atRest($response, $handler, $request)
    {
        if ($response instanceof \WP_Error || self::exempt()) {
            return $response;
        }
        $slug = self::ownerOf($handler['callback'] ?? null, WP_PLUGIN_DIR);
        $mode = $slug !== '' ? self::modeOf($slug) : '';
        if ($mode === '') {
            return $response;
        }
        $route = $request instanceof \WP_REST_Request ? (string) $request->get_route() : '';
        if (self::stop($slug, $mode, 'rest', $route, true)) {
            return new \WP_Error('draco_blocked', __('This request was stopped for security reasons.', 'draco-insomnis'), ['status' => 403]);
        }

        return $response;
    }

    /** Records the request; in block mode refuses it (AJAX and admin-post: the firewall's page). Returns whether it was refused. */
    private static function stop(string $slug, string $mode, string $entry, string $what, bool $rest = false): bool
    {
        $s = self::shielded()[$slug] ?? [];
        $blocking = $mode === self::BLOCK;
        $ip = Guard::clientIp();
        Store::ensureTables();
        Store::log($ip, Input::server('REMOTE_ADDR'), 'vpatch:' . substr($slug, 0, 30), ['score' => $blocking ? 100 : 60, 'verdict' => $blocking ? 'bot' : 'doubtful', 'reasons' => ['vpatch_' . $entry]], substr(Input::server('HTTP_USER_AGENT'), 0, 255), [
            'plugin' => $slug,
            'entry' => $entry,
            'what' => substr($what, 0, 120),
            'cve' => (string) ($s['cve'] ?? ''),
        ]);
        if (!$blocking) {
            return false;
        }
        if (!$rest) {
            Waf::refuse('vpatch');
        }

        return true;
    }

    private static function record(string $endpoint, string $slug, string $mode, string $what): void
    {
        Store::ensureTables();
        Store::log('0.0.0.0', '0.0.0.0', $endpoint, ['score' => 0, 'verdict' => 'human', 'reasons' => ['vpatch']], '', ['plugin' => $slug, 'mode' => $mode, 'what' => substr($what, 0, 200)]);
    }

    /** @param array<string, array<string, mixed>> $started */
    private static function tell(array $started): void
    {
        if (!Alerts::enabled()) {
            return;
        }
        $site = wp_specialchars_decode((string) get_bloginfo('name'), ENT_QUOTES);
        $lines = [];
        foreach ($started as $slug => $s) {
            /* translators: 1: plugin, 2: vulnerability, 3: version */
            $lines[] = sprintf(__('%1$s: %2$s. Update it to %3$s or later.', 'draco-insomnis'), $slug, (string) $s['title'] . ((string) $s['cve'] !== '' ? ' (' . (string) $s['cve'] . ')' : ''), (string) $s['fixed'] !== '' ? (string) $s['fixed'] : '?');
        }
        $title = __('Plugin shield on', 'draco-insomnis');
        $intro = __('A plugin of your site has a known vulnerability that works without logging in. Until it is updated, Draco blocks visitors from its entry points. The shield is a stopgap: the fix is the update.', 'draco-insomnis');
        foreach (Alerts::recipients() as $to) {
            Template::send($to, sprintf('[%s] %s', $site, $title), $intro . "\n\n" . implode("\n", $lines), $title, array_merge([$intro], $lines), ['tone' => 'orange']);
        }
    }

    // The plugin's folder: its PHP files refused straight from the web (block mode)

    /** 'ok' (the server obeys), 'not_effective' (it does not: taken away again) or 'no_write'. */
    private static function guardFolder(string $slug): string
    {
        $dir = trailingslashit(WP_PLUGIN_DIR) . $slug;
        if (!is_dir($dir)) {
            return 'no_write';
        }
        $file = $dir . '/.htaccess';
        $before = is_file($file) ? (string) file_get_contents($file) : '';
        if (str_contains($before, self::BEGIN)) {
            return 'ok';
        }
        $section = self::BEGIN . "\n<IfModule mod_authz_core.c>\n<FilesMatch \"\\.(php|phtml|phar)$\">\nRequire all denied\n</FilesMatch>\n</IfModule>\n<IfModule !mod_authz_core.c>\n<FilesMatch \"\\.(php|phtml|phar)$\">\nOrder allow,deny\nDeny from all\n</FilesMatch>\n</IfModule>\n" . self::END . "\n";
        if (@file_put_contents($file, rtrim($before) . ($before !== '' ? "\n\n" : '') . $section, LOCK_EX) === false) { // phpcs:ignore PluginCheck.CodeAnalysis.WriteFile.PluginDirectoryWrite -- the shield guards another plugin's folder on purpose; updating that plugin replaces the folder and lifts the shield.
            return 'no_write';
        }
        // A harmless PHP file, so the check never runs the plugin's own code if the rule does not work.
        $probe = $dir . '/draco-probe-' . wp_generate_password(12, false, false) . '.php';
        if (@file_put_contents($probe, "<?php echo 'draco-probe';\n") === false) { // phpcs:ignore PluginCheck.CodeAnalysis.WriteFile.PluginDirectoryWrite -- a throwaway probe, deleted below.
            return 'ok';
        }
        $url = plugins_url($slug . '/' . basename($probe));
        $code = 0;
        for ($i = 0; $i < self::CHECKS; $i++) {
            if ($i > 0) {
                sleep(1);
            }
            $code = (int) wp_remote_retrieve_response_code(wp_remote_get(add_query_arg('draco', (string) wp_rand(), $url), ['timeout' => 10, 'redirection' => 0, 'sslverify' => false]));
            if ($code === 403) {
                break;
            }
        }
        wp_delete_file($probe);
        if ($code === 403) {
            return 'ok';
        }
        self::clearFolder($slug);

        return 'not_effective';
    }

    private static function clearFolder(string $slug): void
    {
        $file = trailingslashit(WP_PLUGIN_DIR) . $slug . '/.htaccess';
        if (!is_file($file)) {
            return;
        }
        $content = (string) file_get_contents($file);
        if (!str_contains($content, self::BEGIN)) {
            return;
        }
        $left = trim((string) preg_replace('/' . preg_quote(self::BEGIN, '/') . '.*?' . preg_quote(self::END, '/') . '\n?/s', '', $content));
        if ($left === '') {
            wp_delete_file($file);

            return;
        }
        @file_put_contents($file, $left . "\n", LOCK_EX); // phpcs:ignore PluginCheck.CodeAnalysis.WriteFile.PluginDirectoryWrite -- puts back the plugin's own .htaccess rules without Draco's section.
    }
}
