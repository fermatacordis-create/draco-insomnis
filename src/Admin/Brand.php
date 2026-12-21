<?php

declare(strict_types=1);

namespace DracoInsomnis\Admin;

defined('ABSPATH') || exit;

/**
 * Who made it, and the look of the plugin's own screens: header, module tabs, cards, status pills,
 * switches and mode choosers. Shown only inside the admin screens of this plugin and in the plugin
 * list, never to the site's visitors.
 */
final class Brand
{
    public const PARENT = 'draco-insomnis';
    public const URL_NV = 'https://notoriusvision.com';
    public const URL_OPNV = 'https://opnv.systems';
    public const URL_CODE = 'https://github.com/fermatacordis-create/draco-insomnis';
    public const URL_DOCS = 'https://opnv.systems/project/draco-insomnis/';

    public static function register(): void
    {
        add_action('admin_menu', [self::class, 'menu'], 5);
        // A host plugin creates its own menu at the usual priority: its entry for Draco comes after.
        add_action('admin_menu', [self::class, 'menuNested'], 99);
        add_filter('plugin_row_meta', [self::class, 'rowMeta'], 10, 2);
        add_filter('plugin_action_links_' . plugin_basename(DRACO_INSOMNIS_FILE), [self::class, 'actionLinks']);
        add_action('admin_enqueue_scripts', [self::class, 'enqueue']);
        // Late: other plugins set these for their own screens and may reset them for ours.
        add_filter('parent_file', [self::class, 'highlightParent'], 999);
        add_filter('submenu_file', [self::class, 'highlightSubmenu'], 999);
    }

    /**
     * The menu of the plugin that bundles this copy of Draco, or '' for Draco's own menu.
     *
     * Only a copy bundled inside another plugin (DRACO_INSOMNIS_BUNDLED) can be moved: that
     * plugin answers the draco_insomnis_menu_parent filter with its own menu slug. The standalone
     * plugin always keeps its own menu, even next to that plugin, so it stays a plugin of its own.
     */
    public static function nestedParent(): string
    {
        if (!\DracoInsomnis\Plugin::bundled()) {
            return '';
        }

        return sanitize_key((string) apply_filters('draco_insomnis_menu_parent', ''));
    }

    /** @param mixed $file */
    public static function highlightParent($file)
    {
        $nested = self::nestedParent();
        if ($nested === '' || !isset(self::modules()[self::currentPage()])) {
            return $file;
        }
        // WordPress renames a top-level menu after its first entry; the highlight needs that name.
        global $_wp_real_parent_file;

        return (string) ($_wp_real_parent_file[$nested] ?? $nested);
    }

    /** @param mixed $file */
    public static function highlightSubmenu($file)
    {
        return self::nestedParent() !== '' && isset(self::modules()[self::currentPage()]) ? self::PARENT : $file;
    }

    /**
     * Inside the bundling plugin's menu. Every screen is registered there, so WordPress gives it
     * its title and opens that menu on it; only «Draco Insomnis» is shown, the rest are reached
     * through Draco's tabs.
     */
    public static function menuNested(): void
    {
        $nested = self::nestedParent();
        if ($nested === '') {
            return;
        }
        add_submenu_page($nested, 'Draco Insomnis', 'Draco Insomnis', 'manage_options', self::PARENT, [Overview::class, 'render']);
        $screens = [
            'draco-insomnis-shield' => [\DracoInsomnis\Shield\Admin::class, 'render'],
            'draco-insomnis-forms' => [\DracoInsomnis\Gate\Admin::class, 'render'],
            'draco-insomnis-login' => [\DracoInsomnis\Login\Admin::class, 'render'],
            'draco-insomnis-firewall' => [\DracoInsomnis\Firewall\Admin::class, 'render'],
            'draco-insomnis-anticopy' => [\DracoInsomnis\AntiCopy\Admin::class, 'render'],
            'draco-insomnis-integrity' => [\DracoInsomnis\Guardia\Admin::class, 'render'],
            'draco-insomnis-mail' => [\DracoInsomnis\Mail\Admin::class, 'render'],
            StrictMode::SLUG => [StrictMode::class, 'render'],
        ];
        $modules = self::modules();
        foreach ($screens as $slug => $render) {
            $title = (string) ($modules[$slug][0] ?? 'Draco Insomnis');
            add_submenu_page($nested, $title, $title, 'manage_options', $slug, $render);
        }
        add_action('admin_enqueue_scripts', [self::class, 'hideNestedEntries']);
    }

    /** Only the «Draco Insomnis» entry shows in the host menu. */
    public static function hideNestedEntries(): void
    {
        $rules = [];
        foreach (array_keys(self::modules()) as $slug) {
            if ($slug !== self::PARENT) {
                $rules[] = '#adminmenu a[href="admin.php?page=' . $slug . '"]';
            }
        }
        wp_register_style('draco-insomnis-menu', false, [], DRACO_INSOMNIS_VERSION);
        wp_enqueue_style('draco-insomnis-menu');
        wp_add_inline_style('draco-insomnis-menu', implode(',', $rules) . '{display:none!important}');
    }

    public static function menu(): void
    {
        if (self::nestedParent() !== '') {
            return;
        }
        $title = __('Overview', 'draco-insomnis');
        add_menu_page('Draco Insomnis', 'Draco Insomnis', 'manage_options', self::PARENT, [Overview::class, 'render'], 'dashicons-shield', 81);
        add_submenu_page(self::PARENT, $title, $title, 'manage_options', self::PARENT, [Overview::class, 'render']);
    }

    /** The plugin's screens, in the order of the tabs: slug => [title, dashicon, status]. */
    public static function modules(): array
    {
        $waf = get_option('draco_waf_enabled', 'no') === 'yes' ? (get_option('draco_waf_mode', 'log') === 'block' ? 'on' : 'log') : 'off';
        $copy = 'off';
        foreach (['draco_anticopy_rest', 'draco_anticopy_rate'] as $option) {
            $mode = (string) get_option($option, 'off');
            $copy = $mode === 'block' ? 'on' : ($mode === 'log' && $copy === 'off' ? 'log' : $copy);
        }
        $on = static fn (string $option): string => get_option($option, 'no') === 'yes' ? 'on' : 'off';

        return [
            self::PARENT => [__('Overview', 'draco-insomnis'), 'dashboard', ''],
            'draco-insomnis-shield' => [__('Anti-bot shield', 'draco-insomnis'), 'shield-alt', $on('draco_shield_enabled')],
            'draco-insomnis-forms' => [__('Forms and sign-ups', 'draco-insomnis'), 'feedback', $on('draco_gate_enabled')],
            'draco-insomnis-login' => [__('Two-step login', 'draco-insomnis'), 'lock', $on('draco_mfa_enabled')],
            'draco-insomnis-firewall' => [__('Firewall', 'draco-insomnis') . ' (WAF)', 'privacy', $waf],
            'draco-insomnis-anticopy' => [__('Anti-copy', 'draco-insomnis'), 'hidden', $copy],
            'draco-insomnis-integrity' => [__('Vigía', 'draco-insomnis'), 'visibility', \DracoInsomnis\Guardia\Admin::state()],
            'draco-insomnis-mail' => [__('Site mail (SMTP)', 'draco-insomnis'), 'email-alt', \DracoInsomnis\Mail\Settings::active() ? 'on' : 'off'],
            StrictMode::SLUG => [__('Strict mode', 'draco-insomnis'), 'lock', StrictMode::state()],
        ];
    }

    private static function currentPage(): string
    {
        return sanitize_key((string) ($_GET['page'] ?? '')); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- which screen is open
    }

    public static function enqueue(): void
    {
        $page = self::currentPage();
        if (isset(self::modules()[$page]) || in_array($page, [\DracoInsomnis\Login\Recovery::SLUG, \DracoInsomnis\Login\AppScreen::SLUG, \DracoInsomnis\Login\PasskeyScreen::SLUG, \DracoInsomnis\Login\StepUp::SLUG], true)) {
            wp_enqueue_style('draco-insomnis-admin', plugins_url('assets/admin.css', DRACO_INSOMNIS_FILE), [], DRACO_INSOMNIS_VERSION);
        }
    }

    /**
     * «Settings | Documentation» before «Deactivate» in the plugin list. Settings opens Draco's own
     * screens, for those who may change them; the documentation is the page on opnv.systems.
     *
     * @param array<int|string, string> $links
     * @return array<int|string, string>
     */
    public static function actionLinks(array $links): array
    {
        $own = [];
        if (current_user_can('manage_options')) {
            $own['settings'] = '<a href="' . esc_url(admin_url('admin.php?page=' . self::PARENT)) . '">' . esc_html__('Settings', 'draco-insomnis') . '</a>';
        }
        $own['docs'] = '<a href="' . esc_url(self::URL_DOCS) . '" target="_blank" rel="noopener">' . esc_html__('Documentation', 'draco-insomnis') . '</a>';

        return array_merge($own, $links);
    }

    /** @param list<string> $links @return list<string> */
    public static function rowMeta(array $links, string $file): array
    {
        if ($file === plugin_basename(DRACO_INSOMNIS_FILE)) {
            $links[] = '<a href="' . esc_url(self::URL_OPNV) . '" target="_blank" rel="noopener">OPNV Systems</a>';
            $links[] = '<a href="' . esc_url(self::URL_NV) . '" target="_blank" rel="noopener">Notorius Vision</a>';
        }

        return $links;
    }

    /** Opens the screen: wrapper, header with the logo (and an optional line under the name), module tabs and an optional lead paragraph. */
    public static function open(string $title, string $lead = '', string $tagline = ''): void
    {
        echo '<div class="wrap draco">';
        self::header($title, $tagline);
        if (isset(self::modules()[self::currentPage()])) {
            StrictMode::banner(self::currentPage());
        }
        if ($lead !== '') {
            echo '<div class="draco-lead">';
            foreach (self::leadParagraphs($lead) as $paragraph) {
                echo '<p>' . esc_html($paragraph) . '</p>';
            }
            echo '</div>';
        }
    }

    /**
     * Splits a screen's lead into short paragraphs (two sentences each) so it reads easily. Works on the
     * translated text: a sentence ends at . ! ? (or 。！？) followed by a capital or an opening mark, so
     * abbreviations such as «p. ej.» stay inside their sentence.
     *
     * @return list<string>
     */
    public static function leadParagraphs(string $lead): array
    {
        $sentences = preg_split('/(?<=[.!?])\s+(?=[\p{Lu}«"¿¡(])|(?<=[。！？])/u', trim($lead), -1, PREG_SPLIT_NO_EMPTY);
        if (! is_array($sentences) || $sentences === []) {
            return [trim($lead)];
        }

        return array_values(array_map(static fn (array $pair): string => (string) preg_replace('/(?<=[。！？]) /u', '', trim(implode(' ', $pair))), array_chunk($sentences, 2)));
    }

    public static function close(): void
    {
        self::panels();
        echo '<p class="draco-foot">Draco Insomnis ' . esc_html(DRACO_INSOMNIS_VERSION) . ' · Made in Menorca. · <a href="' . esc_url(self::URL_CODE) . '" target="_blank" rel="noopener">' . esc_html__('Open source (GPL)', 'draco-insomnis') . '</a></p></div>';
    }

    /** @var list<array{0: string, 1: string, 2: string, 3: string}> Notices waiting for the panel. */
    private static array $panelItems = [];
    private static bool $intoPanel = false;

    /**
     * Notices printed by $fn (the result of what was just done) go to the panel in the middle of the
     * screen, the same as OPNV's, instead of a line at the top of the page.
     */
    public static function intoPanel(callable $fn): void
    {
        self::$intoPanel = true;
        try {
            $fn();
        } finally {
            self::$intoPanel = false;
        }
    }

    /**
     * Attributes for a submit button that asks first, in the panel in the middle of the screen (the
     * browser's own box when JavaScript is off). $title: the panel's heading; the button's text if ''.
     */
    public static function ask(string $question, string $title = ''): string
    {
        return ' data-draco-ask="' . esc_attr($question) . '"' . ($title !== '' ? ' data-draco-title="' . esc_attr($title) . '"' : '')
            . ' onclick="return window.dracoAsk?window.dracoAsk(this):confirm(this.getAttribute(\'data-draco-ask\'))"';
    }

    /** The result panel (when something was just done) and the hidden question panel, with their script. */
    private static function panels(): void
    {
        $items = self::$panelItems;
        self::$panelItems = [];
        if ($items !== []) {
            $rank = ['success' => 0, 'info' => 1, 'warning' => 2, 'error' => 3];
            $worst = 'success';
            foreach ($items as $i) {
                if (($rank[$i[0]] ?? 1) > $rank[$worst]) {
                    $worst = isset($rank[$i[0]]) ? $i[0] : 'info';
                }
            }
            $titles = [
                'success' => __('Done', 'draco-insomnis'),
                'info' => __('Note', 'draco-insomnis'),
                'warning' => __('Look at this', 'draco-insomnis'),
                'error' => __('It could not be done', 'draco-insomnis'),
            ];
            $icons = ['success' => 'yes-alt', 'info' => 'info', 'warning' => 'info', 'error' => 'warning'];
            echo '<div class="draco-panel" data-draco-result hidden><div class="draco-panel__backdrop" data-draco-close></div>'
                . '<div class="draco-panel__box draco-panel__box--' . esc_attr($worst) . '" role="dialog" aria-modal="true" aria-labelledby="draco-result-title">'
                . '<h2 id="draco-result-title"><span class="dashicons dashicons-' . esc_attr($icons[$worst]) . '" aria-hidden="true"></span>' . esc_html($titles[$worst]) . '</h2>';
            foreach ($items as [$type, $text, $link, $linkText]) {
                echo '<p class="draco-panel__line draco-panel__line--' . esc_attr($type) . '">' . esc_html($text)
                    . ($link !== '' ? ' <a href="' . esc_url($link) . '">' . esc_html($linkText) . '</a>' : '') . '</p>';
            }
            echo '<div class="draco-panel__actions"><button type="button" class="button button-primary" data-draco-close>' . esc_html__('OK', 'draco-insomnis') . '</button></div></div></div>';
        }
        echo '<div class="draco-panel" id="draco-ask" hidden><div class="draco-panel__backdrop" data-draco-cancel></div>'
            . '<div class="draco-panel__box draco-panel__box--ask" role="dialog" aria-modal="true" aria-labelledby="draco-ask-title">'
            . '<h2 id="draco-ask-title"></h2><p class="draco-panel__line" id="draco-ask-text"></p>'
            . '<div class="draco-panel__actions"><button type="button" class="button" data-draco-cancel>' . esc_html__('Cancel', 'draco-insomnis') . '</button>'
            . '<button type="button" class="button button-primary" id="draco-ask-ok">' . esc_html__('Continue', 'draco-insomnis') . '</button></div></div></div>';
        // Inline, like the toast: these screens load no script file of their own.
        echo '<script>(function(){'
            . 'function show(p,f){document.body.appendChild(p);p.hidden=false;document.body.classList.add("draco-panel-open");(f||p.querySelector(".button-primary")).focus();}'
            . 'function hide(p){p.hidden=true;if(!document.querySelector(".draco-panel:not([hidden])")){document.body.classList.remove("draco-panel-open");}}'
            . 'document.querySelectorAll("[data-draco-result]").forEach(function(p){p.querySelectorAll("[data-draco-close]").forEach(function(b){b.addEventListener("click",function(){hide(p);});});show(p);});'
            . 'try{var u=new URL(location.href),c=false;["result","extra","bulk"].forEach(function(k){if(u.searchParams.has(k)){u.searchParams.delete(k);c=true;}});if(c){history.replaceState(null,"",u.toString());}}catch(x){}'
            . 'var a=document.getElementById("draco-ask"),ok=document.getElementById("draco-ask-ok"),go=null;'
            . 'a.querySelectorAll("[data-draco-cancel]").forEach(function(b){b.addEventListener("click",function(){go=null;hide(a);});});'
            . 'ok.addEventListener("click",function(){var b=go;go=null;hide(a);if(b){b.setAttribute("data-draco-ok","1");b.click();}});'
            . 'document.addEventListener("keydown",function(e){if(e.key!=="Escape"){return;}document.querySelectorAll(".draco-panel:not([hidden])").forEach(function(p){go=null;hide(p);});});'
            . 'window.dracoAsk=function(b){if(b.getAttribute("data-draco-ok")==="1"){b.removeAttribute("data-draco-ok");return true;}'
            . 'document.getElementById("draco-ask-title").textContent=b.getAttribute("data-draco-title")||b.textContent.trim();'
            . 'document.getElementById("draco-ask-text").textContent=b.getAttribute("data-draco-ask");go=b;show(a,ok);return false;};'
            . '})();</script>';
    }

    /** @param string $tagline one short line under the screen's name (ADR 0016 gives Vigía one) */
    public static function header(string $title, string $tagline = ''): void
    {
        $logo = plugins_url('assets/draco-insomnis.webp', DRACO_INSOMNIS_FILE);
        echo '<div class="draco-hero">';
        echo '<img src="' . esc_url($logo) . '" width="60" height="60" alt="">';
        echo '<div class="draco-hero__text"><p class="draco-hero__brand">Draco Insomnis</p><h1>' . esc_html($title) . '</h1>';
        if ($tagline !== '') {
            echo '<p class="draco-hero__tagline">' . esc_html($tagline) . '</p>';
        }
        echo '<p class="draco-hero__motto"><em>Ab insomni custodita dracone</em></p></div>';
        echo '<div class="draco-hero__credits">';
        printf(
            /* translators: %1$s, %2$s, %3$s: brand names with links */
            esc_html__('by %1$s · %2$s · %3$s', 'draco-insomnis'),
            '<a href="' . esc_url(self::URL_NV) . '" target="_blank" rel="noopener">Notorius Vision</a>',
            '<a href="' . esc_url(self::URL_OPNV) . '" target="_blank" rel="noopener">OPNV Systems</a>',
            '<strong>OPNV SOLΞ</strong>'
        );
        echo '</div></div>';
        self::nav();
        // WordPress moves other plugins' notices to this mark instead of into the header.
        echo '<hr class="wp-header-end">';
    }

    private static function nav(): void
    {
        $page = self::currentPage();
        echo '<nav class="draco-nav" aria-label="Draco Insomnis">';
        foreach (self::modules() as $slug => [$label, $icon, $state]) {
            $current = $slug === $page;
            echo '<a href="' . esc_url(admin_url('admin.php?page=' . $slug)) . '"' . ($current ? ' class="is-current" aria-current="page"' : '') . '>'
                . '<span class="dashicons dashicons-' . esc_attr($icon) . '" aria-hidden="true"></span>' . esc_html($label);
            if ($state !== '') {
                echo ' <span class="draco-nav__dot' . ($state === 'off' ? '' : ' is-' . esc_attr($state)) . '" title="' . esc_attr(self::stateLabel($state)) . '"></span>';
            }
            echo '</a>';
        }
        if (\DracoInsomnis\Login\Mfa::active()) {
            $own = get_current_user_id();
            $state = \DracoInsomnis\Login\Recovery::state($own);
            /* translators: %d: number of recovery slots in use */
            $slots = sprintf(__('Slots in use: %d of 3', 'draco-insomnis'), count(\DracoInsomnis\Login\Recovery::emails($own)));
            echo '<a href="' . esc_url(admin_url('users.php?page=' . \DracoInsomnis\Login\Recovery::SLUG)) . '"' . ($page === \DracoInsomnis\Login\Recovery::SLUG ? ' class="is-current" aria-current="page"' : '') . '>'
                . '<span class="dashicons dashicons-sos" aria-hidden="true"></span>' . esc_html__('Recovery e-mail', 'draco-insomnis')
                . ' <span class="draco-nav__dot' . ($state === 'off' ? '' : ' is-' . esc_attr($state)) . '" title="' . esc_attr($slots) . '"></span></a>';
            if (\DracoInsomnis\Login\Mfa::requiredFor(wp_get_current_user())) {
                $app = \DracoInsomnis\Login\AppScreen::state($own);
                echo '<a href="' . esc_url(admin_url('users.php?page=' . \DracoInsomnis\Login\AppScreen::SLUG)) . '"' . ($page === \DracoInsomnis\Login\AppScreen::SLUG ? ' class="is-current" aria-current="page"' : '') . '>'
                    . '<span class="dashicons dashicons-smartphone" aria-hidden="true"></span>' . esc_html__('Login app', 'draco-insomnis')
                    . ' <span class="draco-nav__dot' . ($app === 'off' ? '' : ' is-on') . '" title="' . esc_attr(self::stateLabel($app)) . '"></span></a>';
                $keys = \DracoInsomnis\Login\Passkeys::has($own) ? 'on' : 'off';
                echo '<a href="' . esc_url(admin_url('users.php?page=' . \DracoInsomnis\Login\PasskeyScreen::SLUG)) . '"' . ($page === \DracoInsomnis\Login\PasskeyScreen::SLUG ? ' class="is-current" aria-current="page"' : '') . '>'
                    . '<span class="dashicons dashicons-admin-network" aria-hidden="true"></span>' . esc_html__('Passkeys', 'draco-insomnis')
                    . ' <span class="draco-nav__dot' . ($keys === 'off' ? '' : ' is-on') . '" title="' . esc_attr(self::stateLabel($keys)) . '"></span></a>';
            }
        }
        echo '</nav>';
    }

    public static function stateLabel(string $state): string
    {
        $labels = ['on' => __('On', 'draco-insomnis'), 'log' => __('Log only', 'draco-insomnis'), 'off' => __('Off', 'draco-insomnis')];

        return $labels[$state] ?? $state;
    }

    /** A status pill. $tone: on, log, warn, bad, info or off. */
    public static function pill(string $label, string $tone = 'off'): string
    {
        return '<span class="draco-pill' . ($tone !== 'off' ? ' is-' . esc_attr($tone) : '') . '">' . esc_html($label) . '</span>';
    }

    /** Opens a card; $pill is HTML from pill(). $tone colours the icon: '', warn, bad or info. */
    public static function card(string $icon, string $title, string $subtitle = '', string $pill = '', string $tone = '', string $class = ''): void
    {
        echo '<section class="draco-card' . ($class !== '' ? ' ' . esc_attr($class) : '') . '"><div class="draco-card__head">';
        echo '<span class="draco-card__icon' . ($tone !== '' ? ' is-' . esc_attr($tone) : '') . '"><span class="dashicons dashicons-' . esc_attr($icon) . '" aria-hidden="true"></span></span>';
        echo '<div class="draco-card__title"><h2>' . esc_html($title) . '</h2>';
        if ($subtitle !== '') {
            echo '<p>' . esc_html($subtitle) . '</p>';
        }
        echo '</div>' . wp_kses_post($pill) . '</div><div class="draco-card__body">';
    }

    public static function cardEnd(): void
    {
        echo '</div></section>';
    }

    /** A checkbox drawn as a switch, with a bold label and an optional explanation. */
    public static function toggle(string $name, bool $checked, string $label, string $hint = ''): void
    {
        echo '<label class="draco-switch"><input type="checkbox" name="' . esc_attr($name) . '" value="1" ' . checked($checked, true, false) . '>'
            . '<span class="draco-switch__text"><strong>' . esc_html($label) . '</strong>' . ($hint !== '' ? '<span>' . esc_html($hint) . '</span>' : '') . '</span></label>';
    }

    /**
     * Radio buttons drawn as cards.
     *
     * @param array<string, array{0: string, 1?: string, 2?: string}> $options value => [title, explanation, dashicon]
     * @param string $class Extra class (e.g. draco-modes--stack).
     */
    public static function modes(string $name, string $current, array $options, string $class = ''): void
    {
        echo '<div class="draco-modes' . ($class !== '' ? ' ' . esc_attr($class) : '') . '" role="radiogroup">';
        foreach ($options as $value => $o) {
            echo '<label class="draco-mode"><input type="radio" name="' . esc_attr($name) . '" value="' . esc_attr((string) $value) . '" ' . checked($current, (string) $value, false) . '>'
                . '<span><strong>' . (isset($o[2]) ? '<span class="dashicons dashicons-' . esc_attr($o[2]) . '" aria-hidden="true"></span>' : '') . esc_html($o[0]) . '</strong>'
                . (isset($o[1]) && $o[1] !== '' ? '<small>' . esc_html($o[1]) . '</small>' : '') . '</span></label>';
        }
        echo '</div>';
    }

    /** The row shown in an empty table. */
    public static function emptyRow(int $columns, string $text, string $icon = 'yes-alt'): void
    {
        echo '<tr><td colspan="' . (int) $columns . '" class="draco-empty"><span class="dashicons dashicons-' . esc_attr($icon) . '" aria-hidden="true"></span>' . esc_html($text) . '</td></tr>';
    }

    /**
     * A WordPress notice that stays below the header. $type: success, error, warning or info.
     * $inline: it stays where it is printed; WordPress moves the others to the top of the page.
     */
    public static function notice(string $type, string $text, string $link = '', string $linkText = '', bool $inline = false): void
    {
        if (self::$intoPanel && !$inline) {
            self::$panelItems[] = [$type, $text, $link, $linkText];

            return;
        }
        echo '<div class="notice notice-' . esc_attr($type) . ($inline ? ' inline' : '') . '"><p>' . esc_html($text);
        if ($link !== '') {
            echo ' <a href="' . esc_url($link) . '">' . esc_html($linkText) . '</a>';
        }
        echo '</p></div>';
    }

    /**
     * A short confirmation floating over the screen («Changes saved.»), seen wherever the page was
     * scrolled to. It goes away by itself, can be closed, and the «result» in the address is removed
     * so reloading does not show it again. Not a WordPress .notice, so nothing moves it into the header.
     */
    public static function toast(string $text, string $type = 'success'): void
    {
        $icon = $type === 'success' ? 'yes-alt' : ($type === 'error' ? 'warning' : 'info');
        echo '<div class="draco-toast draco-toast--' . esc_attr($type) . '" role="status" aria-live="polite">'
            . '<span class="dashicons dashicons-' . esc_attr($icon) . '" aria-hidden="true"></span><span>' . esc_html($text) . '</span>'
            . '<button type="button" class="draco-toast__close" aria-label="' . esc_attr__('Close', 'draco-insomnis') . '">&times;</button></div>';
        static $script = false;
        if ($script) {
            return;
        }
        $script = true;
        echo '<script>(function(){var t=document.querySelectorAll(".draco-toast");'
            . 'function hide(e){e.classList.add("is-gone");setTimeout(function(){e.remove();},400);}'
            . 't.forEach(function(e){e.querySelector(".draco-toast__close").addEventListener("click",function(){hide(e);});setTimeout(function(){hide(e);},6000);});'
            . 'try{var u=new URL(location.href);if(u.searchParams.has("result")){u.searchParams.delete("result");history.replaceState(null,"",u.toString());}}catch(x){}})();</script>';
    }

    /** «2026-11-28 05:49:02» on three lines: year and month, the day, the time. */
    public static function when(string $dateTime): string
    {
        if (preg_match('/^(\d{4}-\d{2})-(\d{2})[ T](\d{2}:\d{2}(?::\d{2})?)/', $dateTime, $m) !== 1) {
            return esc_html($dateTime);
        }

        return '<span class="draco-when"><span>' . esc_html($m[1]) . '</span><span class="draco-when__day">' . esc_html($m[2]) . '</span><span>' . esc_html($m[3]) . '</span></span>';
    }

    /** Long text cut to a few lines; the whole of it shows on hover and is copied whole. */
    public static function clamp(string $text, int $lines, bool $code = false): string
    {
        $lines = max(1, min(6, $lines));
        $tag = $code ? 'code' : 'span';

        return '<' . $tag . ' class="draco-clamp" style="-webkit-line-clamp:' . $lines . ';line-clamp:' . $lines . '" title="' . esc_attr($text) . '">' . esc_html($text) . '</' . $tag . '>';
    }
}
