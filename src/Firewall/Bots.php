<?php

declare(strict_types=1);

namespace DracoInsomnis\Firewall;

use DracoInsomnis\Core\BotLists;
use DracoInsomnis\Core\Firewall;
use DracoInsomnis\Plugin;
use DracoInsomnis\WpHost;

defined('ABSPATH') || exit;

/**
 * Crawlers that are not who they say they are (docs/adr/0021). A request that calls itself ClaudeBot,
 * GPTBot, Googlebot… from an address that is not on that company's published list gets a short 403.
 * People never see anything: no person's browser calls itself a crawler.
 *
 * Off by default: the lists come from the companies' own sites (readme, «External services»), so nothing
 * is downloaded until an administrator switches it on. Then they are downloaded once a day (and a minute
 * after switching it on). A list that fails to
 * download keeps the last good copy; one that is ten days old stops counting, so nobody is refused
 * because of a stale list.
 *
 * With early protection on (Draco > Firewall), the check runs before WordPress loads and costs no
 * database query; otherwise it runs here, on plugins_loaded, which is still before the theme and the page.
 */
final class Bots
{
    public const OPTION_MODE = 'draco_bots_mode';
    public const OPTION_LISTS = 'draco_bot_lists';
    public const HOOK_REFRESH = 'draco_bot_lists_refresh';
    public const MODES = ['off', 'log', 'block'];

    public static function register(): void
    {
        add_action(Plugin::HOOK_CLEANUP, [self::class, 'refreshLists']);
        add_action(Plugin::HOOK_CLEANUP, [self::class, 'cleanup']);
        add_action(self::HOOK_REFRESH, [self::class, 'refreshLists']);
        add_action('update_option_' . self::OPTION_MODE, [Early::class, 'refresh'], 10, 0);
        add_action('add_option_' . self::OPTION_MODE, [Early::class, 'refresh'], 10, 0);
        add_action('init', [self::class, 'firstLists']);
    }

    public static function mode(): string
    {
        $mode = (string) get_option(self::OPTION_MODE, 'off');

        return in_array($mode, self::MODES, true) ? $mode : 'off';
    }

    /** @return array<string, array{at: int, nets: list<string>, created: string}> */
    public static function lists(): array
    {
        $lists = get_option(self::OPTION_LISTS, []);

        return is_array($lists) ? $lists : [];
    }

    /** Without any list yet, fetch them in a minute instead of waiting for the daily task. */
    public static function firstLists(): void
    {
        if (self::mode() !== 'off' && self::lists() === [] && !wp_next_scheduled(self::HOOK_REFRESH)) {
            wp_schedule_single_event(time() + 60, self::HOOK_REFRESH);
        }
    }

    /**
     * Downloads every company's list. Keeps the previous copy of a list that fails, and tells the
     * early guard about the new ones.
     */
    public static function refreshLists(): void
    {
        if (self::mode() === 'off') {
            return;
        }
        $lists = self::lists();
        foreach (BotLists::SOURCES as $id => $source) {
            $nets = [];
            $ok = true;
            foreach ($source['urls'] as $url) {
                $res = wp_remote_get($url, ['timeout' => 15, 'redirection' => 3, 'user-agent' => 'Draco Insomnis/' . DRACO_INSOMNIS_VERSION . ' (WordPress; crawler address lists)']);
                $part = is_wp_error($res) || (int) wp_remote_retrieve_response_code($res) !== 200 ? null : BotLists::parse((string) wp_remote_retrieve_body($res));
                if ($part === null || $part === []) {
                    $ok = false;
                    break;
                }
                $nets = array_merge($nets, $part);
            }
            if ($ok) {
                $lists[$id] = ['at' => time(), 'nets' => array_values(array_unique($nets)), 'created' => gmdate('Y-m-d H:i')];
            }
        }
        update_option(self::OPTION_LISTS, $lists, false);
        Early::refresh();
    }

    /** What the early guard needs: the mode and the lists, nothing else. @return array<string, mixed> */
    public static function earlyConfig(): array
    {
        $lists = [];
        foreach (self::lists() as $id => $list) {
            $lists[$id] = ['at' => (int) ($list['at'] ?? 0), 'nets' => array_values(array_map('strval', (array) ($list['nets'] ?? [])))];
        }

        return ['bots_mode' => self::mode(), 'bots' => $lists];
    }

    /**
     * On plugins_loaded, when the early guard did not run. Nobody logged in, no cron, no command line:
     * a fake crawler has none of those.
     */
    public static function boot(): void
    {
        $mode = self::mode();
        if ($mode === 'off' || Early::running() || (defined('WP_CLI') && WP_CLI) || wp_doing_cron() || is_user_logged_in()) {
            return;
        }
        $request = WpHost::request();
        $host = WpHost::get();
        $ip = $request->via($host);
        if (in_array($ip, $host->adminIps(), true) || BotLists::verdict($request->rawUserAgent, $ip, self::lists(), time()) !== 'fake') {
            return;
        }
        $block = $mode === 'block';
        if (wp_mkdir_p(Early::dir()) && BotLists::countFake(Early::dir(), time())['sample']) {
            (new Firewall($host, $block))->record($request, 'fake_bot');
        }
        if ($block) {
            BotLists::refuse();
            exit;
        }
    }

    /** Fake crawlers per day, newest first. @return array<string, int> */
    public static function daily(): array
    {
        return BotLists::daily(Early::dir());
    }

    public static function cleanup(): void
    {
        BotLists::cleanup(Early::dir(), time());
    }
}
