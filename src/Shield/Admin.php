<?php

declare(strict_types=1);

namespace DracoInsomnis\Shield;

use DracoInsomnis\Input;
use DracoInsomnis\Admin\Brand;
use DracoInsomnis\Core\NetList;
use DracoInsomnis\Plugin;
use DracoInsomnis\WpHost;

defined('ABSPATH') || exit;

/** The owner's screen: switch the shield on, see attempts, block and unblock, download evidence. */
final class Admin
{
    public const SLUG = 'draco-insomnis-shield';
    private const ACTION = 'draco_admin';

    public static function register(): void
    {
        add_action('admin_menu', [self::class, 'menu']);
        add_action('admin_post_' . self::ACTION, [self::class, 'save']);
        add_action('admin_post_draco_export', [self::class, 'export']);
        AbuseReport::register();
    }

    public static function menu(): void
    {
        $title = __('Anti-bot shield', 'draco-insomnis');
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
        $do = sanitize_key((string) ($_POST['do'] ?? ''));
        $result = 'ok';
        if ($do === 'settings') {
            update_option(Plugin::OPTION_SHIELD, empty($_POST['shield']) ? 'no' : 'yes');
            $proxy = sanitize_key((string) ($_POST['proxy'] ?? ''));
            // «Use the recommended one»: what the check sees on this very request, whatever the menu says.
            if (!empty($_POST['proxy_recommended'])) {
                $proxy = WpHost::request()->proxySetup()['recommend'];
            }
            update_option(Guard::OPTION_PROXY, in_array($proxy, ['cf', 'xff'], true) ? $proxy : '');
            $trusted = NetList::parse(sanitize_textarea_field(wp_unslash((string) ($_POST['trusted'] ?? ''))));
            update_option(Guard::OPTION_TRUSTED, implode("\n", $trusted), false);
            $nets = NetList::parse(sanitize_textarea_field(wp_unslash((string) ($_POST['nets'] ?? ''))));
            update_option(Guard::OPTION_NETS, implode("\n", $nets), false);
        } elseif ($do === 'block') {
            $done = false;
            $days = Input::postInt('days');
            $reason = sanitize_text_field(wp_unslash((string) ($_POST['reason'] ?? '')));
            foreach (['email', 'ip'] as $kind) {
                $value = sanitize_text_field(wp_unslash((string) ($_POST[$kind] ?? '')));
                if ($value !== '') {
                    $done = Store::block($kind, $value, $days, $reason) || $done;
                }
            }
            $result = $done ? 'ok' : 'refused';
        } elseif ($do === 'unblock') {
            Store::unblock(Input::postInt('id'));
        }
        wp_safe_redirect(admin_url('admin.php?page=' . self::SLUG . '&result=' . $result));
        exit;
    }

    /**
     * «Is this site behind Cloudflare, a CDN or a proxy?» answered for the administrator, from their own
     * visit to this screen: what was found, whether the current choice fits, and a button for the one that does.
     */
    private static function proxyCheck(string $current): void
    {
        $setup = WpHost::request()->proxySetup();
        $seen = Guard::clientIp();
        $texts = [
            'direct' => __('Visits reach this site directly, without Cloudflare or a proxy. The right choice is the connection address.', 'draco-insomnis'),
            'cloudflare' => __('Visits reach this site through Cloudflare. The right choice is the Cloudflare header; otherwise every visitor would look like Cloudflare.', 'draco-insomnis'),
            'local' => __('Visits reach this site through a proxy on its own server or network. The right choice is X-Forwarded-For.', 'draco-insomnis'),
            'remote' => __('A proxy header came from an internet address: a CDN in front of the site, or a proxy in your own network. With a CDN, choose X-Forwarded-For and list its addresses as trusted proxies; otherwise keep the connection address.', 'draco-insomnis'),
        ];
        $fits = $setup['kind'] === 'remote' ? true : $current === $setup['recommend'];
        $tone = $fits ? 'is-ok' : 'is-warn';
        echo '<div class="draco-callout draco-proxy-check ' . esc_attr($tone) . '"><span class="dashicons dashicons-' . ($fits ? 'yes-alt' : 'warning') . '" aria-hidden="true"></span><div>';
        echo '<p><strong>' . esc_html__('Check:', 'draco-insomnis') . '</strong> ' . esc_html($texts[$setup['kind']]) . '</p>';
        /* translators: %s: an IP address */
        echo '<p>' . esc_html(sprintf(__('Draco sees you as %s. A «what is my IP» website should show you the same address; if not, the setting is wrong.', 'draco-insomnis'), $seen)) . '</p>';
        if (!$fits) {
            echo '<p>' . esc_html__('The current choice does not match what was found.', 'draco-insomnis') . ' ';
            submit_button(__('Use the recommended one and save', 'draco-insomnis'), 'secondary small', 'proxy_recommended', false, ['id' => 'draco-proxy-recommended']);
            echo '</p>';
        }
        echo '</div></div>';
    }

    private static function open(string $do): string
    {
        return '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '">'
            . wp_nonce_field(self::ACTION, '_wpnonce', true, false)
            . '<input type="hidden" name="action" value="' . self::ACTION . '"><input type="hidden" name="do" value="' . esc_attr($do) . '">';
    }

    public static function render(): void
    {
        if (AbuseReport::wanted()) {
            AbuseReport::render();

            return;
        }
        $on = get_option(Plugin::OPTION_SHIELD, 'no') === 'yes';
        $proxy = (string) get_option(Guard::OPTION_PROXY, '');
        $result = sanitize_key((string) ($_GET['result'] ?? '')); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- display only

        Brand::open(__('Anti-bot shield', 'draco-insomnis'), __('Stops programs that create fake accounts before the account exists. The bot is told "registration complete" after a short wait, and the attempt is kept as evidence. Nothing is sent back to the attacker.', 'draco-insomnis'));
        if ($result === 'refused') {
            Brand::notice('error', __('Nothing was blocked: the value is not valid, belongs to an administrator, or is your own address.', 'draco-insomnis'));
        } elseif ($result === 'ok') {
            Brand::toast(__('Changes saved.', 'draco-insomnis'));
        } elseif ($result === 'report_sent') {
            Brand::notice('success', __('Abuse report sent. Replies will arrive at the administrator e-mail.', 'draco-insomnis'));
        } elseif ($result === 'report_failed') {
            Brand::notice('error', __('The abuse report could not be sent: WordPress could not deliver the e-mail. Check the site mail settings.', 'draco-insomnis'));
        } elseif ($result === 'report_refused') {
            Brand::notice('error', __('The abuse report was not sent: an address, subject and message are needed, and the limits (one per address every 30 days, 5 a day) must allow it.', 'draco-insomnis'));
        }

        echo '<div class="draco-grid">';
        Brand::card('shield-alt', __('Settings', 'draco-insomnis'), __('WordPress, WooCommerce and RealHomes sign-up forms.', 'draco-insomnis'), Brand::pill(Brand::stateLabel($on ? 'on' : 'off'), $on ? 'on' : 'off'));
        echo self::open('settings'); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
        Brand::toggle('shield', $on, __('Protect sign-ups (WordPress, WooCommerce and RealHomes)', 'draco-insomnis'), __('A hidden trap field and a signed page stamp, with no puzzles for people. A sign-up that looks like a program is told «registration complete», but no account is created. Rarely a real person (JavaScript off, on some VPNs) is taken for one: if someone could not sign up, look at «Recent suspicious attempts».', 'draco-insomnis'));
        $trusted = (string) get_option(Guard::OPTION_TRUSTED, '');
        self::proxyCheck($proxy);
        $setup = WpHost::request()->proxySetup();
        // The choices are for sites behind a proxy: open when one is seen or something else is chosen.
        echo '<details class="draco-advanced"' . ($setup['kind'] !== 'direct' || $proxy !== '' ? ' open' : '') . '><summary>' . esc_html__('Advanced: proxy and CDN', 'draco-insomnis') . '</summary>';
        echo '<div class="draco-field"><label for="draco-proxy">' . esc_html__('Visitor address', 'draco-insomnis') . '</label><select id="draco-proxy" name="proxy" style="max-width:100%">';
        foreach (['' => __('Connection address (safest; use this unless the site is behind a proxy)', 'draco-insomnis'), 'cf' => __('Cloudflare header (only if every visit goes through Cloudflare)', 'draco-insomnis'), 'xff' => __('X-Forwarded-For (only behind your own proxy or CDN)', 'draco-insomnis')] as $value => $label) {
            echo '<option value="' . esc_attr($value) . '"' . selected($proxy, $value, false) . '>' . esc_html($label) . '</option>';
        }
        echo '</select>';
        echo '<p class="description">' . esc_html__('Which address Draco takes as the visitor\'s, everywhere: blocks, the firewall, the failed-login limit, countries and anti-copy. If it does not match how visits reach the site, every visitor can look like the same address, and one block or limit then hits everyone. Keep the first choice unless the check above recommends another.', 'draco-insomnis') . '</p>';
        if (WpHost::request()->proxyHeaderIgnored($proxy, $trusted)) {
            /* translators: %s: the connection address, e.g. 203.0.113.7 */
            echo '<p class="description" style="color:#b32d2e">' . esc_html(sprintf(__('The header is ignored: this connection (%s) does not come from Cloudflare or from a trusted proxy. If your proxy is on the internet, add its addresses below.', 'draco-insomnis'), WpHost::request()->remote())) . '</p>';
        }
        echo '</div>';
        echo '<div class="draco-field"><label for="draco-trusted">' . esc_html__('Trusted proxies (one per line; empty = this server and private networks)', 'draco-insomnis') . '</label>';
        echo '<textarea id="draco-trusted" name="trusted" rows="2" class="large-text code">' . esc_textarea($trusted) . '</textarea>';
        echo '<p class="description">' . esc_html__('Only for a proxy or CDN of your own on the internet: the addresses whose forwarded visitor address Draco believes. A line like 203.0.113.0/24 covers 256 addresses. Leave it empty unless the check above tells you to fill it.', 'draco-insomnis') . '</p></div>';
        echo '</details>';
        echo '<div class="draco-field"><label for="draco-nets">' . esc_html__('Rented-server networks to watch, besides the ones already known (one per line)', 'draco-insomnis') . '</label>';
        echo '<textarea id="draco-nets" name="nets" rows="3" class="large-text code">' . esc_textarea((string) get_option(Guard::OPTION_NETS, '')) . '</textarea>';
        echo '<p class="description">' . esc_html__('Address ranges of server companies; a line like 198.51.100.0/24 covers 256 addresses. Sign-ups from them count as more suspicious, and with «Forms and sign-ups» on, their messages and comments wait without a confirmation e-mail until you press «Deliver now».', 'draco-insomnis') . '</p></div>';
        submit_button(__('Save', 'draco-insomnis'), 'primary', 'submit', false);
        echo '</form>';
        Brand::cardEnd();

        Brand::card('dismiss', __('Block a sender', 'draco-insomnis'), __('Sign-ups with this e-mail or from this address are refused, and with «Forms and sign-ups» on, its messages and comments are held. While the firewall is on, a blocked address can read pages but cannot log in or send anything, orders included. Never an administrator, nor your own address.', 'draco-insomnis'), '', 'bad');
        echo self::open('block'); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
        echo '<div class="draco-field"><label for="draco-b-email">' . esc_html__('E-mail', 'draco-insomnis') . '</label><input id="draco-b-email" type="email" name="email" class="large-text"></div>';
        echo '<div class="draco-inline"><div class="draco-field"><label for="draco-b-ip">' . esc_html__('IP or range (e.g. 203.0.113.0/24)', 'draco-insomnis') . '</label><input id="draco-b-ip" type="text" name="ip"></div>';
        echo '<div class="draco-field"><label for="draco-b-days">' . esc_html__('For', 'draco-insomnis') . '</label><select id="draco-b-days" name="days">';
        foreach (Store::BLOCK_DAYS as $days) {
            echo '<option value="' . (int) $days . '"' . selected($days, 30, false) . '>' . esc_html(Store::daysLabel($days)) . '</option>';
        }
        echo '</select></div></div>';
        echo '<p class="description">' . esc_html__('A range or «Forever» can also shut out real customers who share that network.', 'draco-insomnis') . '</p>';
        echo '<div class="draco-field" style="margin-top:12px"><label for="draco-b-reason">' . esc_html__('Reason', 'draco-insomnis') . '</label><input id="draco-b-reason" type="text" name="reason" class="large-text"></div>';
        submit_button(__('Block', 'draco-insomnis'), 'secondary', 'submit', false);
        echo '</form>';
        Brand::cardEnd();
        echo '</div>';

        $blocks = Store::activeBlocks();
        /* translators: %d: number of active blocks */
        $count = sprintf(__('Active: %d', 'draco-insomnis'), count($blocks));
        Brand::card('lock', __('Active blocks', 'draco-insomnis'), '', Brand::pill($count, $blocks === [] ? 'off' : 'bad'), '', 'draco-card--flush');
        echo '<div class="draco-table-wrap"><table class="widefat striped draco-table"><thead><tr><th>' . esc_html__('Type', 'draco-insomnis') . '</th><th>' . esc_html__('Value', 'draco-insomnis') . '</th><th>' . esc_html__('Until (UTC)', 'draco-insomnis') . '</th><th>' . esc_html__('Reason', 'draco-insomnis') . '</th><th></th></tr></thead><tbody>';
        $kinds = ['ip' => 'IP', 'net' => __('Range', 'draco-insomnis'), 'email' => __('E-mail', 'draco-insomnis'), 'allow' => __('Allowed', 'draco-insomnis')];
        foreach ($blocks as $b) {
            $until = (string) $b['until_at'] === Store::FOREVER ? __('Forever', 'draco-insomnis') : (string) $b['until_at'];
            echo '<tr><td>' . wp_kses_post(Brand::pill($kinds[(string) $b['kind']] ?? (string) $b['kind'], (string) $b['kind'] === 'allow' ? 'on' : 'bad')) . '</td><td><span class="draco-code">' . esc_html((string) $b['value']) . '</span></td><td>' . esc_html($until) . '</td><td>' . esc_html((string) $b['reason']) . '</td><td>'
                . self::open('unblock') . '<input type="hidden" name="id" value="' . (int) $b['id'] . '"><button class="button-link">' . esc_html__('Unblock', 'draco-insomnis') . '</button></form></td></tr>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
        }
        if ($blocks === []) {
            Brand::emptyRow(5, __('None.', 'draco-insomnis'));
        }
        echo '</tbody></table></div>';
        Brand::cardEnd();

        $reasons = [
            'blocked' => __('already blocked', 'draco-insomnis'), 'privileged_role' => __('asked for an admin role', 'draco-insomnis'),
            'unknown_role' => __('role that does not exist', 'draco-insomnis'), 'honeypot' => __('filled the trap field', 'draco-insomnis'),
            'stamp_invalid' => __('forged page stamp', 'draco-insomnis'), 'stamp_missing' => __('never loaded the page', 'draco-insomnis'), 'stamp_expired' => __('page stamp too old', 'draco-insomnis'),
            'too_fast' => __('too fast', 'draco-insomnis'), 'random_username' => __('random username', 'draco-insomnis'),
            'hosting_network' => __('rented server', 'draco-insomnis'), 'repeat_offender' => __('repeat offender', 'draco-insomnis'),
            'script_client' => __('a script, not a browser', 'draco-insomnis'),
        ];
        Brand::card('list-view', __('Recent suspicious attempts', 'draco-insomnis'), __('Kept for 90 days. Three bot attempts in a day block the address for a week. "Evidence" downloads everything from that address as a CSV file to attach to an abuse report to the network provider.', 'draco-insomnis'), '', 'info', 'draco-card--flush');
        echo '<div class="draco-table-wrap"><table class="widefat striped draco-table"><thead><tr><th>' . esc_html__('Date (UTC)', 'draco-insomnis') . '</th><th>IP</th><th>' . esc_html__('Where', 'draco-insomnis') . '</th><th>' . esc_html__('Points', 'draco-insomnis') . '</th><th>' . esc_html__('Verdict', 'draco-insomnis') . '</th><th>' . esc_html__('Why', 'draco-insomnis') . '</th><th>' . esc_html__('User / e-mail', 'draco-insomnis') . '</th><th></th></tr></thead><tbody>';
        // The firewall and anti-copy have their own lists.
        $rows = array_values(array_filter(Store::recent(100), static fn (array $r): bool => !str_starts_with((string) $r['endpoint'], 'waf:') && !str_starts_with((string) $r['endpoint'], 'anticopy:') && (string) $r['endpoint'] !== \DracoInsomnis\Core\Abuse::ENDPOINT));
        foreach (array_slice($rows, 0, 50) as $r) {
            $fields = json_decode((string) $r['fields'], true);
            $fields = is_array($fields) ? $fields : [];
            $why = array_map(static fn (string $k): string => $reasons[$k] ?? $k, array_filter(explode(',', (string) $r['reasons'])));
            $export = wp_nonce_url(admin_url('admin-post.php?action=draco_export&ip=' . rawurlencode((string) $r['ip'])), 'draco_export');
            $verdict = $r['verdict'] === 'bot' ? Brand::pill(__('Bot', 'draco-insomnis'), 'bad') : Brand::pill(__('Doubtful', 'draco-insomnis'), 'warn');
            echo '<tr><td>' . esc_html((string) $r['created_at']) . '</td><td><span class="draco-code">' . esc_html((string) $r['ip']) . '</span></td><td>' . esc_html((string) $r['endpoint']) . '</td><td>' . (int) $r['score'] . '</td><td>'
                . wp_kses_post($verdict) . '</td><td>' . esc_html(implode(', ', $why)) . '</td><td>'
                . esc_html(trim((string) ($fields['username'] ?? '') . ' ' . (string) ($fields['email'] ?? ''))) . '</td><td><a href="' . esc_url($export) . '">' . esc_html__('Evidence', 'draco-insomnis') . '</a> · <a href="' . esc_url(AbuseReport::url((string) $r['ip'])) . '">' . esc_html__('Report', 'draco-insomnis') . '</a></td></tr>';
        }
        if ($rows === []) {
            Brand::emptyRow(8, $on ? __('No suspicious attempts yet.', 'draco-insomnis') : __('The shield is off.', 'draco-insomnis'), $on ? 'yes-alt' : 'marker');
        }
        echo '</tbody></table></div>';
        Brand::cardEnd();
        AbuseReport::listCard();
        Brand::close();
    }

    public static function export(): void
    {
        if (!current_user_can('manage_options')) {
            wp_die(esc_html__('You are not allowed to do this.', 'draco-insomnis'), 403);
        }
        check_admin_referer('draco_export');
        $ip = (string) filter_var(wp_unslash((string) ($_GET['ip'] ?? '')), FILTER_VALIDATE_IP);
        if ($ip === '') {
            wp_die(esc_html__('Invalid address.', 'draco-insomnis'), 400);
        }
        nocache_headers();
        header('Content-Type: text/csv; charset=utf-8');
        header('Content-Disposition: attachment; filename="evidence-' . str_replace(':', '-', $ip) . '-' . gmdate('Ymd') . '.csv"');
        $out = fopen('php://output', 'w');
        if ($out === false) {
            exit;
        }
        // kind and known_attack: what a firewall event was after (Firewall\Explain), for the provider reading it.
        fputcsv($out, ['site', 'time_utc', 'client_ip', 'connection_ip', 'endpoint', 'score', 'verdict', 'reasons', 'kind', 'known_attack', 'user_agent', 'username', 'email', 'role', 'referer'], ',', '"', '');
        $site = home_url('/');
        foreach (Store::byIp($ip) as $r) {
            $f = json_decode((string) $r['fields'], true);
            $f = is_array($f) ? $f : [];
            $requested = (string) ($f['referer'] ?? '');
            $waf = str_starts_with((string) $r['endpoint'], 'waf:');
            fputcsv($out, [
                $site, $r['created_at'], $r['ip'], $r['remote_addr'], $r['endpoint'], $r['score'], $r['verdict'], $r['reasons'],
                $waf ? \DracoInsomnis\Firewall\Explain::kind((string) $r['reasons'], $requested) : '', $waf ? \DracoInsomnis\Firewall\Explain::signature($requested) : '',
                self::cell((string) $r['user_agent']),
                self::cell((string) ($f['username'] ?? '')), self::cell((string) ($f['email'] ?? '')), self::cell((string) ($f['role'] ?? '')), self::cell($requested),
            ], ',', '"', '');
        }
        fclose($out); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
        exit;
    }

    /** What the bot typed must not run as a formula when the CSV is opened in a spreadsheet. */
    private static function cell(string $v): string
    {
        return $v !== '' && str_contains("=+-@\t\r", $v[0]) ? "'" . $v : $v;
    }

    /**
     * Compact “Active blocks” card for Forms / Mail. Unblock posts to $postAction with do=unblock.
     *
     * @param list<string> $kinds
     */
    public static function renderSharedBlocksCard(string $postAction, string $nonceAction, array $kinds = ['email', 'ip']): void
    {
        $blocks = array_values(array_filter(
            Store::activeBlocks(),
            static fn (array $b): bool => in_array((string) $b['kind'], $kinds, true)
        ));
        /* translators: %d: number of active blocks */
        $count = sprintf(__('Active: %d', 'draco-insomnis'), count($blocks));
        Brand::card(
            'lock',
            __('Active blocks', 'draco-insomnis'),
            __('Blocked addresses stay here until you unblock them or they expire. Clearing the list above does not remove them. Forms and sign-ups from a blocked address get the same “almost done” answer as everyone else, so they cannot tell.', 'draco-insomnis'),
            Brand::pill($count, $blocks === [] ? 'off' : 'bad'),
            '',
            'draco-card--flush'
        );
        echo '<div class="draco-table-wrap"><table class="widefat striped draco-table"><thead><tr><th>' . esc_html__('Type', 'draco-insomnis') . '</th><th>' . esc_html__('Value', 'draco-insomnis') . '</th><th>' . esc_html__('Until (UTC)', 'draco-insomnis') . '</th><th>' . esc_html__('Reason', 'draco-insomnis') . '</th><th></th></tr></thead><tbody>';
        $labels = ['ip' => 'IP', 'net' => __('Range', 'draco-insomnis'), 'email' => __('E-mail', 'draco-insomnis')];
        foreach ($blocks as $b) {
            $until = (string) $b['until_at'] === Store::FOREVER ? __('Forever', 'draco-insomnis') : (string) $b['until_at'];
            echo '<tr><td>' . wp_kses_post(Brand::pill($labels[(string) $b['kind']] ?? (string) $b['kind'], 'bad')) . '</td><td><span class="draco-code">' . esc_html((string) $b['value']) . '</span></td><td>' . esc_html($until) . '</td><td>' . esc_html((string) $b['reason']) . '</td><td>'
                . '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '" style="display:inline">'
                . wp_nonce_field($nonceAction, '_wpnonce', true, false) // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- wp_nonce_field() escapes its own output.
                . '<input type="hidden" name="action" value="' . esc_attr($postAction) . '"><input type="hidden" name="do" value="unblock">'
                . '<input type="hidden" name="id" value="' . (int) $b['id'] . '"><button class="button-link">' . esc_html__('Unblock', 'draco-insomnis') . '</button></form></td></tr>';
        }
        if ($blocks === []) {
            Brand::emptyRow(5, __('None.', 'draco-insomnis'));
        }
        echo '</tbody></table></div>';
        echo '<p class="draco-toolbar" style="padding-top:10px;padding-bottom:16px"><a href="' . esc_url(admin_url('admin.php?page=' . self::SLUG)) . '">' . esc_html__('Full block list in Anti-bot shield →', 'draco-insomnis') . '</a></p>';
        Brand::cardEnd();
    }
}
