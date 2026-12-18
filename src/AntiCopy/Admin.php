<?php

declare(strict_types=1);

namespace DracoInsomnis\AntiCopy;

use DracoInsomnis\Admin\Brand;
use DracoInsomnis\Firewall\Bots;
use DracoInsomnis\Input;
use DracoInsomnis\Shield\Store;

defined('ABSPATH') || exit;

/** The owner's screen for the anti-copy module. */
final class Admin
{
    public const SLUG = 'draco-insomnis-anticopy';
    private const ACTION = 'draco_anticopy_admin';

    public static function register(): void
    {
        add_action('admin_menu', [self::class, 'menu'], 14);
        add_action('admin_post_' . self::ACTION, [self::class, 'save']);
    }

    public static function menu(): void
    {
        $title = __('Anti-copy', 'draco-insomnis');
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
        foreach ([Guard::OPTION_REST => 'rest', Guard::OPTION_RATE => 'rate'] as $option => $field) {
            $mode = Input::post($field);
            update_option($option, in_array($mode, Guard::MODES, true) ? $mode : 'off');
        }
        $allow = isset($_POST['allow']) && is_string($_POST['allow']) ? sanitize_textarea_field(wp_unslash($_POST['allow'])) : '';
        update_option(Guard::OPTION_REST_ALLOW, $allow, false);
        $bots = Input::post('bots');
        update_option(Bots::OPTION_MODE, in_array($bots, Bots::MODES, true) ? $bots : 'log');
        update_option(Guard::OPTION_RATE_IP, max(10, Input::postInt('rate_ip', Guard::DEFAULT_RATE_IP)));
        update_option(Guard::OPTION_RATE_NET, max(10, Input::postInt('rate_net', Guard::DEFAULT_RATE_NET)));
        wp_safe_redirect(admin_url('admin.php?page=' . self::SLUG . '&result=ok'));
        exit;
    }

    /**
     * Crawlers that are not who they say they are (Firewall\Bots, docs/adr/0021).
     *
     * @param array<string, array<int, string>> $modes
     */
    private static function botsCard(array $modes, callable $pill): void
    {
        $mode = Bots::mode();
        Brand::card('admin-users', __('Fake crawlers', 'draco-insomnis'), __('Many robots copy sites under the name of a well-known crawler (ClaudeBot, GPTBot, Googlebot…), because sites let those in. Each of those companies publishes the addresses its crawler uses; Draco downloads the lists once a day and answers «Forbidden» to a request that uses the name from any other address. People never see it: no browser calls itself a crawler. The real crawlers are never touched, and a list that could not be downloaded for ten days stops counting.', 'draco-insomnis'), $pill($mode));
        Brand::modes('bots', $mode, $modes);
        $names = [
            'anthropic' => 'Anthropic (ClaudeBot)', 'openai_gptbot' => 'OpenAI (GPTBot)', 'openai_search' => 'OpenAI (OAI-SearchBot)',
            'openai_user' => 'OpenAI (ChatGPT-User)', 'perplexity_bot' => 'Perplexity (PerplexityBot)', 'perplexity_user' => 'Perplexity (Perplexity-User)',
            'google' => 'Google', 'bing' => 'Bing', 'apple' => 'Apple (Applebot)',
        ];
        $lists = Bots::lists();
        echo '<table class="widefat striped draco-table"><thead><tr><th>' . esc_html__('Crawler', 'draco-insomnis') . '</th><th>' . esc_html__('Address ranges', 'draco-insomnis') . '</th><th>' . esc_html__('Downloaded (UTC)', 'draco-insomnis') . '</th></tr></thead><tbody>';
        foreach (array_keys(\DracoInsomnis\Core\BotLists::SOURCES) as $id) {
            $list = is_array($lists[$id] ?? null) ? $lists[$id] : [];
            $count = count((array) ($list['nets'] ?? []));
            $at = (int) ($list['at'] ?? 0);
            $when = $at > 0 ? gmdate('Y-m-d H:i', $at) : __('not yet', 'draco-insomnis');
            $fresh = $at >= time() - \DracoInsomnis\Core\BotLists::STALE_AFTER;
            echo '<tr><td>' . esc_html($names[$id] ?? $id) . '</td><td>' . esc_html((string) $count) . '</td><td>' . esc_html($when) . ($at > 0 && !$fresh ? ' ' . Brand::pill(__('Too old: not used', 'draco-insomnis'), 'bad') : '') . '</td></tr>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Brand::pill() escapes
        }
        echo '</tbody></table>';
        $daily = Bots::daily();
        $line = [];
        foreach ($daily as $day => $count) {
            $line[] = $day . ': ' . number_format_i18n($count);
        }
        echo '<p class="draco-hint">' . esc_html__('Fake crawlers seen per day:', 'draco-insomnis') . ' ' . esc_html($line === [] ? __('none yet', 'draco-insomnis') : implode(' · ', $line)) . '</p>';
        echo '<p class="draco-hint">' . esc_html__('With early protection on (Firewall screen), the check runs before WordPress loads and costs almost nothing; without it, it runs as soon as the plugins load. Only a sample goes to the firewall\'s list, so thousands of fake visits never become thousands of database rows.', 'draco-insomnis') . '</p>';
        Brand::cardEnd();
    }

    public static function render(): void
    {
        Brand::open(__('Anti-copy', 'draco-insomnis'), __('Makes it harder to copy the whole site in one go, without getting in the way of visitors or search engines. People logged in and the addresses an administrator used are never limited. Start with "Log only" for a few days and look at the list below.', 'draco-insomnis'));
        if (Input::get('result') === 'ok') {
            Brand::toast(__('Changes saved.', 'draco-insomnis'));
        }
        $modes = static fn (): array => [
            'off' => [__('Off', 'draco-insomnis'), __('Nothing is checked.', 'draco-insomnis')],
            'log' => [__('Log only', 'draco-insomnis'), __('Writes down what it would stop, without stopping it.', 'draco-insomnis'), 'visibility'],
            'block' => [__('Block', 'draco-insomnis'), __('Stops it, and writes it down.', 'draco-insomnis'), 'dismiss'],
        ];
        $pill = static function (string $mode): string {
            $state = $mode === 'block' ? 'on' : $mode;

            return Brand::pill(Brand::stateLabel($state), $state);
        };
        $rest = Guard::mode(Guard::OPTION_REST);
        $rate = Guard::mode(Guard::OPTION_RATE);
        echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '">';
        wp_nonce_field(self::ACTION);
        echo '<input type="hidden" name="action" value="' . esc_attr(self::ACTION) . '">';
        echo '<div class="draco-grid">';
        Brand::card('rest-api', __('Content API', 'draco-insomnis'), __('WordPress publishes every post, page and image as data at /wp-json/wp/v2/, which lets anyone download the whole site in a few requests. «Block» closes those reads to visitors who are not logged in, while the pages stay public: theme features that load posts with JavaScript (load more, live search, sliders), apps and other sites reading your posts stop working for them. Start with «Log only» and add the routes they use below.', 'draco-insomnis'), $pill($rest));
        Brand::modes('rest', $rest, $modes());
        echo '<div class="draco-field"><label for="draco_allow">' . esc_html__('Routes that stay open', 'draco-insomnis') . '</label>';
        echo '<textarea id="draco_allow" name="allow" rows="4" class="large-text code" placeholder="/wp/v2/posts">' . esc_textarea((string) get_option(Guard::OPTION_REST_ALLOW, '')) . '</textarea>';
        echo '<p class="description">' . esc_html__('One per line, for example /wp/v2/posts if your theme loads more posts with JavaScript. The log below shows which routes visitors really use. Other APIs (forms, shop, embeds) are never affected.', 'draco-insomnis') . '</p></div>';
        Brand::cardEnd();

        Brand::card('performance', __('Pace', 'draco-insomnis'), __('Limits how many pages one address can ask for in a minute; over the limit, visitors see «Too many requests» until the minute ends. A school, an office or a phone network can share one address, and among robots only Google, Bing, Apple and Yandex are never limited: uptime monitors, link previews of social networks and SEO tools are. Start with «Log only».', 'draco-insomnis'), $pill($rate));
        Brand::modes('rate', $rate, $modes());
        $ip = (int) get_option(Guard::OPTION_RATE_IP, Guard::DEFAULT_RATE_IP);
        $net = (int) get_option(Guard::OPTION_RATE_NET, Guard::DEFAULT_RATE_NET);
        echo '<div class="draco-inline"><div class="draco-field"><label for="draco-rate-ip">' . esc_html__('Pages per minute from one address', 'draco-insomnis') . '</label><input id="draco-rate-ip" type="number" min="10" name="rate_ip" value="' . esc_attr((string) $ip) . '" class="small-text"></div>';
        echo '<div class="draco-field"><label for="draco-rate-net">' . esc_html__('Pages per minute from one network (the 256 addresses around it)', 'draco-insomnis') . '</label><input id="draco-rate-net" type="number" min="10" name="rate_net" value="' . esc_attr((string) $net) . '" class="small-text"></div></div>';
        echo '<p class="draco-hint">' . esc_html__('Defaults: 120 per address and 600 per network. Lower numbers stop copiers sooner but catch more real people.', 'draco-insomnis') . '</p>';
        echo '<p class="draco-hint">' . esc_html__('Only requests that reach WordPress count: images, styles and pages served by a cache do not. Each counted request writes two small counters, so on a very busy site without an object cache keep this off or in log mode.', 'draco-insomnis') . '</p>';
        Brand::cardEnd();

        self::botsCard($modes(), $pill);
        echo '</div><p>';
        submit_button(__('Save', 'draco-insomnis'), 'primary', 'submit', false);
        echo '</p></form>';

        $labels = [
            'anticopy_rest' => __('content API', 'draco-insomnis'),
            'anticopy_rate_ip' => __('too fast, one address', 'draco-insomnis'),
            'anticopy_rate_net' => __('too fast, one network', 'draco-insomnis'),
        ];
        $kinds = [
            'content' => __('content', 'draco-insomnis'),
            'search' => __('search', 'draco-insomnis'),
            'identity' => __('user accounts', 'draco-insomnis'),
        ];
        Brand::card('list-view', __('Recent', 'draco-insomnis'), __('"Answer" is what the visitor got: 401 means the door was closed, 200 that the content was sent. Anonymous visitors always get 401 from /wp/v2/users/me, with or without Draco.', 'draco-insomnis'), '', 'info', 'draco-card--flush');
        $cols = [__('Date (UTC)', 'draco-insomnis'), 'IP', __('What', 'draco-insomnis'), __('Address requested', 'draco-insomnis'), __('Answer', 'draco-insomnis'), __('Browser', 'draco-insomnis'), __('Result', 'draco-insomnis')];
        // Readable without sideways scrolling: the long cells wrap and are cut to a few lines.
        echo '<div class="draco-table-wrap draco-table-wrap--fit"><table class="widefat striped draco-table draco-table--log"><thead><tr>';
        foreach ($cols as $c) {
            echo '<th>' . esc_html($c) . '</th>';
        }
        echo '</tr></thead><tbody>';
        $rows = Store::recentWhere('anticopy:');
        foreach ($rows as $r) {
            $reason = (string) $r['reasons'];
            $blocked = str_ends_with($reason, '_block');
            $key = (string) preg_replace('/_(block|log)$/', '', $reason);
            $fields = json_decode((string) $r['fields'], true);
            $fields = is_array($fields) ? $fields : [];
            $path = (string) ($fields['referer'] ?? '');
            $what = $labels[$key] ?? $key;
            if ($key === 'anticopy_rest' && $path !== '') {
                $what .= ' · ' . $kinds[Guard::routeKind($path)];
            }
            $status = (string) ($fields['status'] ?? '');
            $result = $blocked ? Brand::pill(__('Blocked', 'draco-insomnis'), 'bad') : Brand::pill(__('Would block', 'draco-insomnis'), 'log');
            // phpcs:disable WordPress.Security.EscapeOutput.OutputNotEscaped -- every part is escaped where it is built
            echo '<tr><td data-label="' . esc_attr($cols[0]) . '">' . Brand::when((string) $r['created_at']) . '</td>'
                . '<td data-label="IP" class="draco-ip"><span class="draco-code">' . esc_html((string) $r['ip']) . '</span></td>'
                . '<td data-label="' . esc_attr($cols[2]) . '" class="draco-nowrap draco-what">' . esc_html($what) . '</td>'
                . '<td data-label="' . esc_attr($cols[3]) . '" class="draco-addr">' . Brand::clamp($path, 4, true) . '</td>'
                . '<td data-label="' . esc_attr($cols[4]) . '" class="draco-nowrap">' . esc_html($status !== '' ? $status : '–') . '</td>'
                . '<td data-label="' . esc_attr($cols[5]) . '" class="draco-ua">' . Brand::clamp((string) $r['user_agent'], 4) . '</td>'
                . '<td data-label="' . esc_attr($cols[6]) . '" class="draco-nowrap">' . wp_kses_post($result) . '</td></tr>';
            // phpcs:enable
        }
        if ($rows === []) {
            Brand::emptyRow(7, __('Nothing recorded yet.', 'draco-insomnis'));
        }
        echo '</tbody></table></div>';
        Brand::cardEnd();
        Brand::close();
    }
}
