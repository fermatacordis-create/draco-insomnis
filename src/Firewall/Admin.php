<?php

declare(strict_types=1);

namespace DracoInsomnis\Firewall;

use DracoInsomnis\Input;
use DracoInsomnis\Admin\Brand;
use DracoInsomnis\Shield\Store;

defined('ABSPATH') || exit;

/** The owner's screen for the firewall. */
final class Admin
{
    public const SLUG = 'draco-insomnis-firewall';
    private const ACTION = 'draco_waf_admin';
    /** What was typed in the security.txt fields when it did not validate, per user, for a few minutes. */
    private const TYPED = 'draco_sectxt_typed_';

    public static function register(): void
    {
        add_action('admin_menu', [self::class, 'menu'], 13);
        add_action('admin_post_' . self::ACTION, [self::class, 'save']);
    }

    public static function menu(): void
    {
        $title = __('Firewall', 'draco-insomnis') . ' (WAF)'; // WAF is a name, the same in every language.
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
        $do = Input::post('do');
        if ($do === 'test') {
            wp_safe_redirect(admin_url('admin.php?page=' . self::SLUG . '&test=' . rawurlencode(self::runTest())));
            exit;
        }
        if ($do === 'early_on' || $do === 'early_off') {
            Early::set($do === 'early_on');
            wp_safe_redirect(admin_url('admin.php?page=' . self::SLUG . '#draco-early'));
            exit;
        }
        if ($do === 'geo_update') {
            wp_safe_redirect(admin_url('admin.php?page=' . self::SLUG . '&geo=' . (GeoFilter::update() === '' ? 'ok' : 'fail') . '#draco-geo'));
            exit;
        }
        if ($do === 'geo') {
            $mode = Input::post('geo_mode');
            update_option(GeoFilter::OPTION_MODE, in_array($mode, ['block', 'allow'], true) ? $mode : 'off');
            update_option(GeoFilter::OPTION_SCOPE, Input::post('geo_scope') === 'site' ? 'site' : 'sensitive');
            update_option(GeoFilter::OPTION_ACTION, Input::post('geo_action') === 'block' ? 'block' : 'log');
            update_option(GeoFilter::OPTION_COUNTRIES, implode(', ', \DracoInsomnis\Core\Geo::parseList(Input::post('geo_countries'))), true);
            $fetched = '';
            if (GeoFilter::mode() !== 'off' && \DracoInsomnis\Core\Geo::built(GeoFilter::file()) === '') {
                $fetched = '&geo=' . (GeoFilter::update() === '' ? 'ok' : 'fail');
            }
            wp_safe_redirect(admin_url('admin.php?page=' . self::SLUG . '&result=ok' . $fetched . '#draco-geo'));
            exit;
        }
        if ($do === 'review') {
            $ok = Review::decide(Input::postInt('id'), Input::post('decision'), Input::postInt('days'));
            wp_safe_redirect(admin_url('admin.php?page=' . self::SLUG . '&result=' . ($ok ? 'ok' : 'refused') . '#draco-reviews'));
            exit;
        }
        update_option(Waf::OPTION_ENABLED, empty($_POST['enabled']) ? 'no' : 'yes');
        update_option(Waf::OPTION_MODE, Input::post('mode') === 'block' ? 'block' : 'log');
        foreach ([Waf::OPTION_HIDE_USERS => 'hide_users', Waf::OPTION_XMLRPC_OFF => 'xmlrpc_off', Waf::OPTION_LOGIN_LIMIT => 'login_limit', Headers::OPTION_SAFE => 'headers', Headers::OPTION_HSTS => 'hsts', Headers::OPTION_MIC => 'headers_mic', Versions::OPTION => 'hide_versions', SecurityTxt::OPTION => 'securitytxt'] as $option => $field) {
            update_option($option, empty($_POST[$field]) ? 'no' : 'yes');
        }
        // Only what validates is kept: an e-mail address or an https:// address. Something written that does
        // not validate is no longer dropped in silence: the previous value stays, the screen says which
        // field and keeps what was typed so it can be corrected.
        $typed = ['contact' => trim(Input::post('securitytxt_contact')), 'policy' => trim(Input::post('securitytxt_policy'))];
        $bad = [];
        foreach ([SecurityTxt::OPTION_CONTACT => 'contact', SecurityTxt::OPTION_POLICY => 'policy'] as $option => $field) {
            $clean = $field === 'contact' ? SecurityTxt::contact($typed[$field]) : SecurityTxt::policy($typed[$field]);
            if ($typed[$field] !== '' && $clean === '') {
                $bad[] = $field;
                continue;
            }
            update_option($option, $clean, false);
        }
        // Mic exception only applies with the safe headers and when OPNV-WP is on the site.
        if (get_option(Headers::OPTION_SAFE, 'no') !== 'yes' || !Headers::opnvWpPresent()) {
            update_option(Headers::OPTION_MIC, 'no');
        }
        if ($bad !== []) {
            set_transient(self::TYPED . get_current_user_id(), $typed, 10 * MINUTE_IN_SECONDS);
            wp_safe_redirect(admin_url('admin.php?page=' . self::SLUG . '&result=ok&sectxt=' . implode(',', $bad) . '#draco-securitytxt'));
            exit;
        }
        wp_safe_redirect(admin_url('admin.php?page=' . self::SLUG . '&result=ok'));
        exit;
    }

    /** Sends the signed attack-shaped request to the site itself. Returns rule|mode, or an error code. */
    private static function runTest(): string
    {
        if (!Waf::active()) {
            return 'off';
        }
        $url = add_query_arg(['draco_test' => Waf::TEST_ATTACK, 'cb' => wp_generate_password(8, false)], home_url('/'));
        $response = wp_remote_get($url, [
            'timeout' => 15,
            'redirection' => 0,
            'sslverify' => apply_filters('https_local_ssl_verify', false), // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals -- WordPress core filter
            'headers' => ['X-Draco-Test' => Waf::testToken(time()), 'Cache-Control' => 'no-cache'],
        ]);
        if (is_wp_error($response)) {
            return 'error';
        }
        $result = (string) wp_remote_retrieve_header($response, 'x-draco-test-result');
        if ($result === '') {
            // Something in front of WordPress (the hosting's firewall or CDN) answered first.
            return (int) wp_remote_retrieve_response_code($response) === 403 ? 'upstream' : 'unseen';
        }

        return $result;
    }

    private static function testNotice(string $test): void
    {
        [$rule, $mode] = array_pad(explode('|', $test, 2), 2, '');
        if ($rule === 'off') {
            Brand::notice('warning', __('The firewall is off: switch it on and save, then test again.', 'draco-insomnis'));
        } elseif ($rule === 'error' || $rule === 'unseen') {
            Brand::notice('warning', __('The test could not reach the site from the server itself (some hostings do not allow it). The firewall may still work: look at "Recent attacks".', 'draco-insomnis'));
        } elseif ($rule === 'upstream') {
            Brand::notice('success', __('The test was stopped before it reached WordPress, by the hosting\'s own firewall. Good: two layers.', 'draco-insomnis'));
        } elseif ($rule === 'none') {
            Brand::notice('error', __('The test attack was not recognised. Please report it to Draco Insomnis.', 'draco-insomnis'));
        } elseif ($mode === 'block') {
            Brand::notice('success', __('Works: a database injection was recognised and blocked (403).', 'draco-insomnis'));
        } else {
            Brand::notice('success', __('Works: a database injection was recognised. In "Log only" it is written down but not stopped; switch to "Block" when you are ready.', 'draco-insomnis'));
        }
    }

    public static function render(): void
    {
        $on = get_option(Waf::OPTION_ENABLED, 'no') === 'yes';
        $mode = (string) get_option(Waf::OPTION_MODE, 'log');
        Brand::open(__('Firewall', 'draco-insomnis') . ' (WAF)', __('Stops requests with the shape of an attack (database injection, reading server files, running code, scripts in links) and the scanners that look for weak spots. People who can edit the site are never inspected.', 'draco-insomnis'));
        if (Input::get('result') === 'ok') {
            Brand::toast(__('Changes saved.', 'draco-insomnis'));
        }
        $test = Input::get('test');
        if ($test !== '') {
            self::testNotice($test);
        }
        if (defined('DRACO_WAF_OFF') && DRACO_WAF_OFF) {
            Brand::notice('warning', __('DRACO_WAF_OFF is set in wp-config.php: the firewall is off. Remove that line once the problem is fixed.', 'draco-insomnis'));
        }
        $state = $on ? ($mode === 'block' ? 'on' : 'log') : 'off';
        Brand::card('privacy', __('Settings', 'draco-insomnis'), '', Brand::pill(Brand::stateLabel($state), $state));
        echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '">';
        wp_nonce_field(self::ACTION);
        echo '<input type="hidden" name="action" value="' . esc_attr(self::ACTION) . '">';
        Brand::toggle('enabled', $on, __('Switch on the firewall', 'draco-insomnis'), __('Checks every visit, except those of people who can edit the site, and records or stops attacks as chosen below. Hiding user names, the failed-login limit, the XML-RPC options and the country filter work only while this is on.', 'draco-insomnis'));
        Brand::modes('mode', $mode, [
            'log' => [__('Log only', 'draco-insomnis'), __('Attacks are written down, not stopped: start here for a few days and look at «Recent attacks». Even in this mode, blocked addresses cannot log in or send forms, and the failed-login limit applies.', 'draco-insomnis'), 'visibility'],
            'block' => [__('Block', 'draco-insomnis'), __('Attack-shaped requests get a «Request blocked» page, with a form to ask you for a review. Five in 10 minutes put the address on the block list for 7 days: it can still read pages, but cannot log in, comment, send forms or check out.', 'draco-insomnis'), 'dismiss'],
        ]);
        Brand::toggle('hide_users', get_option(Waf::OPTION_HIDE_USERS, 'yes') === 'yes', __('Hide the list of user names from anonymous visitors (?author=1 and /wp-json/wp/v2/users), the first step of password attacks', 'draco-insomnis'));
        Brand::toggle('login_limit', get_option(Waf::OPTION_LOGIN_LIMIT, 'yes') === 'yes', __('Limit failed logins: 10 in 10 minutes lock that address out of the login for 30 minutes', 'draco-insomnis'), __('During those 30 minutes even the right password is refused, for you too. An office or a phone network shared by many people counts as one address.', 'draco-insomnis'));
        Brand::toggle('headers', get_option(Headers::OPTION_SAFE, 'no') === 'yes', __('Send security headers on public pages (no sniffing of file types, no framing by other sites, less referrer data, no camera, microphone or location for embedded content)', 'draco-insomnis'), __('Safe for almost every site. If your pages are shown inside another site, in a frame, they stop showing there. If another plugin or the server already sends one of these headers, Draco leaves it alone.', 'draco-insomnis'));
        if (Headers::opnvWpPresent()) {
            Brand::toggle(
                'headers_mic',
                get_option(Headers::OPTION_MIC, 'no') === 'yes',
                __('Allow the microphone for this site (OPNV Accessibility voice commands)', 'draco-insomnis'),
                __('Lets this site\'s own pages ask for the microphone, for voice commands; reading aloud never needs it. Camera, location and embedded content stay blocked. Works only while security headers are on.', 'draco-insomnis')
            );
        }
        Brand::toggle('hsts', get_option(Headers::OPTION_HSTS, 'no') === 'yes', __('Force HTTPS in browsers for 6 months (HSTS)', 'draco-insomnis'), __('Only when the whole site works on HTTPS and will keep working: browsers remember it and refuse plain HTTP until it expires.', 'draco-insomnis'));
        Brand::toggle(
            'hide_versions',
            Versions::active(),
            __('Hide versions on public pages (WordPress, theme and plugins)', 'draco-insomnis'),
            __('Removes the WordPress, theme and plugin version numbers from the page source, so robots looking for old versions learn less. It protects nothing on its own: keep everything updated. readme.html and license.txt can still be opened, because the web server sends them without WordPress: ask your hosting to block them.', 'draco-insomnis')
        );
        Brand::toggle(
            'securitytxt',
            get_option(SecurityTxt::OPTION, 'no') === 'yes',
            __('Publish /.well-known/security.txt (how to report a security problem)', 'draco-insomnis'),
            SecurityTxt::atRoot()
                ? __('A public file that tells people who find a security problem how to reach you. Anyone can read it, robots included, so use an address you do not mind getting spam at. Draco renews its expiry date by itself.', 'draco-insomnis')
                : __('Not possible here: the standard wants the file at the root of the domain, and this WordPress is in a folder.', 'draco-insomnis')
        );
        // A value that did not validate on the last save: say which, and give back what was typed.
        $bad = array_intersect(explode(',', Input::get('sectxt')), ['contact', 'policy']);
        $typed = $bad !== [] ? get_transient(self::TYPED . get_current_user_id()) : false;
        delete_transient(self::TYPED . get_current_user_id());
        $typed = is_array($typed) ? $typed : [];
        $contactValue = in_array('contact', $bad, true) && isset($typed['contact']) ? (string) $typed['contact'] : (string) preg_replace('/^mailto:/', '', (string) get_option(SecurityTxt::OPTION_CONTACT, ''));
        $policyValue = in_array('policy', $bad, true) && isset($typed['policy']) ? (string) $typed['policy'] : (string) get_option(SecurityTxt::OPTION_POLICY, '');
        echo '<div id="draco-securitytxt"></div>';
        if (in_array('contact', $bad, true)) {
            echo '<p class="draco-callout is-warn draco-field-error" role="alert"><span class="dashicons dashicons-warning" aria-hidden="true"></span><span>' . esc_html__('The contact was not saved: write an e-mail address or an address starting with https://. The previous one is kept.', 'draco-insomnis') . '</span></p>';
        }
        if (in_array('policy', $bad, true)) {
            echo '<p class="draco-callout is-warn draco-field-error" role="alert"><span class="dashicons dashicons-warning" aria-hidden="true"></span><span>' . esc_html__('The policy page was not saved: it must be an address starting with https://. The previous one is kept.', 'draco-insomnis') . '</span></p>';
        }
        echo '<div class="draco-inline"><div class="draco-field"><label for="draco-securitytxt-contact">' . esc_html__('Contact (e-mail or https:// address)', 'draco-insomnis') . '</label><input id="draco-securitytxt-contact" type="text" name="securitytxt_contact" class="regular-text" value="' . esc_attr($contactValue) . '"' . (in_array('contact', $bad, true) ? ' aria-invalid="true"' : '') . '></div>';
        // type="text", not "url": a browser refusing the whole form over this one field blocked every other change too.
        echo '<div class="draco-field"><label for="draco-securitytxt-policy">' . esc_html__('Policy page (optional, https://)', 'draco-insomnis') . '</label><input id="draco-securitytxt-policy" type="text" inputmode="url" name="securitytxt_policy" class="regular-text" value="' . esc_attr($policyValue) . '"' . (in_array('policy', $bad, true) ? ' aria-invalid="true"' : '') . '></div></div>';
        if (SecurityTxt::active()) {
            echo '<p class="description"><a href="' . esc_url(home_url(SecurityTxt::PATH)) . '" target="_blank" rel="noopener">' . esc_html(home_url(SecurityTxt::PATH)) . '</a></p>';
        } elseif (get_option(SecurityTxt::OPTION, 'no') === 'yes' && SecurityTxt::contact() === '') {
            echo '<p class="description">' . esc_html__('Not published yet: write a valid contact.', 'draco-insomnis') . '</p>';
        }
        Brand::toggle('xmlrpc_off', get_option(Waf::OPTION_XMLRPC_OFF, 'no') === 'yes', __('Turn off XML-RPC completely', 'draco-insomnis'), __('XML-RPC is an old way for apps to connect to WordPress. Turning it off stops the WordPress mobile app, Jetpack and some publishing tools. While the firewall is on, the part used to try hundreds of passwords at once is always blocked.', 'draco-insomnis'));
        echo '<p style="margin-top:12px">';
        submit_button(__('Save', 'draco-insomnis'), 'primary', 'submit', false);
        echo '</p></form>';
        echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '" style="margin-top:8px">';
        wp_nonce_field(self::ACTION);
        echo '<input type="hidden" name="action" value="' . esc_attr(self::ACTION) . '"><input type="hidden" name="do" value="test">';
        submit_button(__('Test the firewall', 'draco-insomnis'), 'secondary', 'submit', false);
        echo ' <span class="description">' . esc_html__('Sends a harmless attack-shaped request to the site and tells you what happened. It is not logged.', 'draco-insomnis') . '</span></form>';
        Brand::cardEnd();
        self::early($on);

        $rules = [
            'waf_scanner' => __('scanner tool', 'draco-insomnis'), 'waf_probe' => __('looking for sensitive files', 'draco-insomnis'),
            'waf_sqli' => __('database injection', 'draco-insomnis'), 'waf_traversal' => __('reading server files', 'draco-insomnis'),
            'waf_code' => __('running code', 'draco-insomnis'), 'waf_xss' => __('script in the link', 'draco-insomnis'),
            'waf_multicall' => __('many passwords in one XML-RPC call', 'draco-insomnis'),
            'waf_fake_bot' => __('a crawler\'s name from an address that is not that crawler\'s', 'draco-insomnis'),
            'waf_geo' => __('country not allowed', 'draco-insomnis'),
            // What "looking for sensitive files" was looking for (Explain::kind()).
            'secrets' => __('looking for configuration and keys', 'draco-insomnis'),
            'backup' => __('looking for backup copies', 'draco-insomnis'),
            'log' => __('looking for logs', 'draco-insomnis'),
            'info' => __('looking for server information pages', 'draco-insomnis'),
            'admin_tool' => __('looking for database tools', 'draco-insomnis'),
            'installer' => __('looking for installers', 'draco-insomnis'),
            'exploit' => __('trying a known exploit', 'draco-insomnis'),
            'shell' => __('looking for a back door', 'draco-insomnis'),
            'probe' => __('looking for sensitive files', 'draco-insomnis'),
        ];
        $admins = \DracoInsomnis\WpHost::get()->adminIps();
        self::summary($rules, $admins);
        self::reviews();
        self::geo();

        Brand::card('warning', __('Recent attacks', 'draco-insomnis'), __('Kept for 90 days. "Evidence" downloads everything from that address for an abuse report. In log-only mode they appear as "Would block". Rows from an administrator\'s address (your own tests) are marked, cannot be reported and do not count in the summary.', 'draco-insomnis'), '', 'warn', 'draco-card--flush');
        $cols = [__('Date (UTC)', 'draco-insomnis'), 'IP', __('What', 'draco-insomnis'), __('Address requested', 'draco-insomnis'), __('Answer', 'draco-insomnis'), __('Browser', 'draco-insomnis'), __('Result', 'draco-insomnis'), ''];
        // Readable without sideways scrolling: the long cells wrap and are cut to a few lines.
        echo '<div class="draco-table-wrap draco-table-wrap--fit"><table class="widefat striped draco-table draco-table--log"><thead><tr>';
        foreach ($cols as $c) {
            echo '<th>' . esc_html($c) . '</th>';
        }
        echo '</tr></thead><tbody>';
        $rows = Store::recentWhere('waf:');
        foreach ($rows as $r) {
            $fields = json_decode((string) $r['fields'], true);
            $requested = (string) (is_array($fields) ? ($fields['referer'] ?? '') : '');
            $ip = (string) $r['ip'];
            $own = in_array($ip, $admins, true);
            $what = $rules[Explain::kind((string) $r['reasons'], $requested)] ?? (string) $r['reasons'];
            $signature = Explain::signature($requested);
            $answer = Explain::answer((string) $r['verdict']);
            $export = wp_nonce_url(admin_url('admin-post.php?action=draco_export&ip=' . rawurlencode($ip)), 'draco_export');
            $result = $r['verdict'] === 'bot' ? Brand::pill(__('Blocked', 'draco-insomnis'), 'bad') : Brand::pill(__('Would block', 'draco-insomnis'), 'log');
            $actions = '<a href="' . esc_url($export) . '">' . esc_html__('Evidence', 'draco-insomnis') . '</a>'
                . ($own ? '' : '<span class="draco-sep"> · </span><a href="' . esc_url(\DracoInsomnis\Shield\AbuseReport::url($ip)) . '">' . esc_html__('Report', 'draco-insomnis') . '</a>');
            // phpcs:disable WordPress.Security.EscapeOutput.OutputNotEscaped -- every part is escaped where it is built
            echo '<tr><td data-label="' . esc_attr($cols[0]) . '">' . Brand::when((string) $r['created_at']) . '</td>'
                // One wrapper per cell: on narrow screens the cell is a two-column grid (label, value).
                . '<td data-label="IP" class="draco-ip"><span><span class="draco-code">' . esc_html($ip) . '</span>'
                . ($own ? '<br>' . wp_kses_post(Brand::pill(__('Your address (administrator)', 'draco-insomnis'), 'log')) : '') . '</span></td>'
                . '<td data-label="' . esc_attr($cols[2]) . '" class="draco-nowrap draco-what"><span>' . esc_html($what) . ($signature !== '' ? '<br><strong>' . esc_html($signature) . '</strong>' : '') . '</span></td>'
                . '<td data-label="' . esc_attr($cols[3]) . '" class="draco-addr">' . Brand::clamp($requested, 4, true) . '</td>'
                . '<td data-label="' . esc_attr($cols[4]) . '" class="draco-nowrap">' . esc_html($answer !== '' ? $answer : '–') . '</td>'
                . '<td data-label="' . esc_attr($cols[5]) . '" class="draco-ua">' . Brand::clamp((string) $r['user_agent'], 4) . '</td>'
                . '<td data-label="' . esc_attr($cols[6]) . '" class="draco-nowrap">' . wp_kses_post($result) . '</td>'
                . '<td class="draco-nowrap draco-acts">' . $actions . '</td></tr>';
            // phpcs:enable
        }
        if ($rows === []) {
            Brand::emptyRow(8, $on ? __('No attacks seen yet.', 'draco-insomnis') : __('The firewall is off.', 'draco-insomnis'), $on ? 'yes-alt' : 'marker');
        }
        echo '</tbody></table></div>';
        Brand::cardEnd();
        echo '<div class="draco-callout"><span class="dashicons dashicons-sos" aria-hidden="true"></span><span>' . esc_html__('If the firewall ever blocks you, add define(\'DRACO_WAF_OFF\', true); to wp-config.php, log in, look at this list and remove the line.', 'draco-insomnis') . '</span></div>';
        Brand::close();
    }

    /**
     * @param array<string, string> $rules
     * @param list<string> $admins Administrators' addresses: their own tests do not count.
     */
    private static function summary(array $rules, array $admins): void
    {
        $sum = Store::wafSummary(7, $admins, [Explain::class, 'kind']);
        /* translators: 1: attacks seen, 2: of them blocked */
        $line = sprintf(__('%1$d attacks seen, %2$d blocked.', 'draco-insomnis'), $sum['total'], $sum['blocked']);
        Brand::card('chart-bar', __('Last 7 days', 'draco-insomnis'), $line, '', 'info');
        if ($sum['total'] > 0) {
            echo '<div class="draco-inline" style="align-items:flex-start;gap:32px"><div><strong>' . esc_html__('What', 'draco-insomnis') . '</strong><ul>';
            foreach ($sum['rules'] as $rule => $n) {
                echo '<li>' . esc_html($rules[$rule] ?? $rule) . ': ' . (int) $n . '</li>';
            }
            echo '</ul></div><div><strong>' . esc_html__('Busiest addresses', 'draco-insomnis') . '</strong><ul>';
            foreach ($sum['ips'] as $ip => $n) {
                echo '<li><span class="draco-code">' . esc_html($ip) . '</span>: ' . (int) $n . '</li>';
            }
            echo '</ul></div></div>';
        }
        Brand::cardEnd();
    }

    /** Early protection: on or off, and what happened the last time. */
    private static function early(bool $wafOn): void
    {
        $status = Early::status();
        $enabled = Early::enabled();
        $state = $enabled && $status['state'] === Early::OK ? 'on' : ($enabled && $status['state'] === Early::PENDING ? 'log' : 'off');
        echo '<div id="draco-early"></div>';
        Brand::card(
            'shield-alt',
            __('Early protection', 'draco-insomnis'),
            __('Starts the firewall rules and the block list a moment earlier, before WordPress and its plugins load, so an attack on a weak plugin is stopped before that plugin\'s code runs. Draco adds a small file and a line to the server settings, checks that the site still opens, and undoes it by itself if not. Logged-in people are left to the normal firewall.', 'draco-insomnis'),
            Brand::pill(Brand::stateLabel($state), $state)
        );
        $messages = [
            Early::OK => __('On: PHP loads Draco before WordPress.', 'draco-insomnis'),
            Early::PENDING => __('Written. The server reads .user.ini again within a few minutes; Draco checks by itself.', 'draco-insomnis'),
            Early::NOT_SUPPORTED => __('This server does not let a site do this from its own files. Ask your hosting to have PHP load the file draco-insomnis-early.php, in the site\'s root, before every request.', 'draco-insomnis'),
            Early::OTHER_PREPEND => __('Another file already loads first, probably from another security plugin. Draco leaves it alone.', 'draco-insomnis'),
            Early::NO_WRITE => __('Draco cannot write the files it needs in the site\'s root.', 'draco-insomnis'),
            Early::NOT_EFFECTIVE => __('The server ignored the line, so Draco took it out again.', 'draco-insomnis'),
            Early::SITE_DOWN => __('The site stopped answering after the change, so Draco undid it at once.', 'draco-insomnis'),
        ];
        if (isset($messages[$status['state']]) && ($enabled || $status['state'] !== Early::OK)) {
            $warn = !in_array($status['state'], [Early::OK, Early::PENDING], true);
            echo '<p class="draco-callout ' . ($warn ? 'is-warn' : 'is-info') . '"><span class="dashicons dashicons-' . ($warn ? 'warning' : 'info') . '" aria-hidden="true"></span><span>' . esc_html($messages[$status['state']]) . '</span></p>';
        }
        if (!$wafOn && !$enabled) {
            echo '<p class="description">' . esc_html__('Switch on the firewall first.', 'draco-insomnis') . '</p>';
        } else {
            echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '">';
            wp_nonce_field(self::ACTION);
            echo '<input type="hidden" name="action" value="' . esc_attr(self::ACTION) . '"><input type="hidden" name="do" value="' . ($enabled ? 'early_off' : 'early_on') . '">';
            submit_button($enabled ? __('Switch off early protection', 'draco-insomnis') : __('Switch on early protection', 'draco-insomnis'), $enabled ? 'secondary' : 'primary', 'submit', false);
            echo '</form>';
        }
        Brand::cardEnd();
    }

    private static function geo(): void
    {
        $mode = GeoFilter::mode();
        $built = \DracoInsomnis\Core\Geo::built(GeoFilter::file());
        $fetch = Input::get('geo');
        echo '<div id="draco-geo"></div>';
        if ($fetch === 'fail') {
            Brand::notice('error', __('The country list could not be downloaded. The filter does nothing until it is there; try "Update the country list" later.', 'draco-insomnis'));
        } elseif ($fetch === 'ok') {
            Brand::toast(__('Country list downloaded.', 'draco-insomnis'));
        }
        $state = $mode === 'off' ? 'off' : (get_option(GeoFilter::OPTION_ACTION, 'log') === 'block' ? 'on' : 'log');
        Brand::card('admin-site-alt3', __('Countries', 'draco-insomnis'), __('Refuses or logs visits from the countries you choose; it works only while the firewall is on. Search engines, people you let through and addresses an administrator used recently are skipped, but logging in from somewhere new is not: with «Only the countries listed» you can shut yourself out of the login and the dashboard. Start with «Log only» and with logging in, signing up and forms; if you are locked out, add define(\'DRACO_WAF_OFF\', true); to wp-config.php.', 'draco-insomnis'), Brand::pill(Brand::stateLabel($state), $state));
        echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '">';
        wp_nonce_field(self::ACTION);
        echo '<input type="hidden" name="action" value="' . esc_attr(self::ACTION) . '"><input type="hidden" name="do" value="geo">';
        $select = static function (string $name, string $label, string $value, array $options): void {
            echo '<div class="draco-field"><label for="draco-' . esc_attr($name) . '">' . esc_html($label) . '</label><select id="draco-' . esc_attr($name) . '" name="' . esc_attr($name) . '">';
            foreach ($options as $key => $text) {
                echo '<option value="' . esc_attr((string) $key) . '"' . selected($value, (string) $key, false) . '>' . esc_html($text) . '</option>';
            }
            echo '</select></div>';
        };
        echo '<div class="draco-inline">';
        $select('geo_mode', __('Filter', 'draco-insomnis'), $mode, ['off' => __('Off', 'draco-insomnis'), 'block' => __('Refuse the countries listed', 'draco-insomnis'), 'allow' => __('Only the countries listed', 'draco-insomnis')]);
        $select('geo_scope', __('Where', 'draco-insomnis'), (string) get_option(GeoFilter::OPTION_SCOPE, 'sensitive'), ['sensitive' => __('Logging in, signing up and forms (recommended)', 'draco-insomnis'), 'site' => __('The whole site', 'draco-insomnis')]);
        $select('geo_action', __('What to do', 'draco-insomnis'), (string) get_option(GeoFilter::OPTION_ACTION, 'log'), ['log' => __('Log only', 'draco-insomnis'), 'block' => __('Block', 'draco-insomnis')]);
        echo '</div><div class="draco-field"><label for="draco-geo_countries">' . esc_html__('Countries (two-letter codes, e.g. ES, FR, DE)', 'draco-insomnis') . '</label>';
        echo '<input id="draco-geo_countries" type="text" name="geo_countries" class="large-text code" value="' . esc_attr((string) get_option(GeoFilter::OPTION_COUNTRIES, '')) . '"></div>';
        submit_button(__('Save', 'draco-insomnis'), 'primary', 'submit', false);
        echo '</form>';
        /* translators: %s: date of the country list, e.g. 2026-11-13 */
        $status = $built === '' ? __('Country list: not downloaded yet (it is downloaded when you switch the filter on).', 'draco-insomnis') : sprintf(__('Country list of %s.', 'draco-insomnis'), substr($built, 0, 4) . '-' . substr($built, 4, 2) . '-' . substr($built, 6, 2));
        echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '" style="margin-top:8px">';
        wp_nonce_field(self::ACTION);
        echo '<input type="hidden" name="action" value="' . esc_attr(self::ACTION) . '"><input type="hidden" name="do" value="geo_update">';
        echo '<span class="description">' . esc_html($status) . ' </span>';
        submit_button(__('Update the country list', 'draco-insomnis'), 'secondary small', 'submit', false);
        echo '</form><p class="description">' . wp_kses_post(sprintf(
            /* translators: %s: link to DB-IP */
            __('IP geolocation by %s (CC BY 4.0). Looked up on your own server: no address is sent anywhere.', 'draco-insomnis'),
            '<a href="https://db-ip.com" target="_blank" rel="noopener">DB-IP</a>'
        )) . '</p>';
        Brand::cardEnd();
    }

    private static function reviews(): void
    {
        $rows = Review::recent();
        $pending = Review::pendingCount();
        /* translators: %d: number of review requests waiting */
        $pill = Brand::pill(sprintf(__('Waiting: %d', 'draco-insomnis'), $pending), $pending > 0 ? 'log' : 'off');
        echo '<div id="draco-reviews"></div>';
        Brand::card('format-chat', __('Review requests', 'draco-insomnis'), __('People the firewall stopped can ask from the block page. «Let through»: the firewall, the country filter and anti-copy no longer check that address for the time chosen; «Deny» changes nothing; «Attacker» puts it on the block list for 90 days. Draco never writes to them: answer from your own mail if you want.', 'draco-insomnis'), $pill, '', 'draco-card--flush');
        echo '<div class="draco-table-wrap"><table class="widefat striped draco-table"><thead><tr><th>' . esc_html__('Date (UTC)', 'draco-insomnis') . '</th><th>IP</th><th>' . esc_html__('E-mail', 'draco-insomnis') . '</th><th>' . esc_html__('Message', 'draco-insomnis') . '</th><th>' . esc_html__('Result', 'draco-insomnis') . '</th></tr></thead><tbody>';
        $states = ['approved' => [__('Let through', 'draco-insomnis'), 'on'], 'denied' => [__('Denied', 'draco-insomnis'), 'off'], 'attacker' => [__('Attacker: blocked', 'draco-insomnis'), 'bad']];
        foreach ($rows as $r) {
            echo '<tr><td>' . esc_html((string) $r['created_at']) . '</td><td><span class="draco-code">' . esc_html((string) $r['ip']) . '</span></td><td>' . esc_html((string) $r['email']) . '</td><td>' . esc_html((string) $r['message']) . '</td><td>';
            if ($r['status'] === 'pending') {
                echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '" class="draco-inline">';
                wp_nonce_field(self::ACTION);
                echo '<input type="hidden" name="action" value="' . esc_attr(self::ACTION) . '"><input type="hidden" name="do" value="review"><input type="hidden" name="id" value="' . (int) $r['id'] . '">';
                echo '<select name="days" aria-label="' . esc_attr__('For', 'draco-insomnis') . '"><option value="1">' . esc_html__('24 hours', 'draco-insomnis') . '</option>';
                foreach ([7, 30, 0] as $days) {
                    echo '<option value="' . (int) $days . '">' . esc_html(Store::daysLabel($days)) . '</option>';
                }
                echo '</select> <button class="button button-primary" name="decision" value="approve">' . esc_html__('Let through', 'draco-insomnis') . '</button> ';
                echo '<button class="button" name="decision" value="deny">' . esc_html__('Deny', 'draco-insomnis') . '</button> ';
                echo '<button class="button-link" name="decision" value="attacker">' . esc_html__('Attacker', 'draco-insomnis') . '</button></form>';
            } else {
                $st = $states[(string) $r['status']] ?? [(string) $r['status'], 'off'];
                echo wp_kses_post(Brand::pill($st[0], $st[1]));
            }
            echo '</td></tr>';
        }
        if ($rows === []) {
            Brand::emptyRow(5, __('No requests.', 'draco-insomnis'), 'yes-alt');
        }
        echo '</tbody></table></div>';
        Brand::cardEnd();
    }
}
