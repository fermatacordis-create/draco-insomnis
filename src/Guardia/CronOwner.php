<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

/**
 * Whose a scheduled task is, without WordPress: the plugin or theme its hook name points to, and
 * whether that plugin or theme is active, installed but switched off, or no longer on the site.
 *
 * A task «without code» used to be listed whatever its origin. Most are left behind by plugins that
 * were deleted (UpdraftPlus, Smush, Hummingbird, All-In-One Security…), and some belong to active
 * plugins that only add their handler when they need it (Rank Math, LiteSpeed Cache, The Events
 * Calendar): those have code and are not listed any more (5-dic-2026, nine sites with 4 to 34 each).
 */
final class CronOwner
{
    public const ACTIVE = 'active';
    public const INACTIVE = 'inactive';
    public const ABSENT = 'absent';
    public const UNKNOWN = 'unknown';

    /**
     * Hook prefixes of well-known plugins and themes: prefix => [name, plugin folders, theme folders].
     * A hook name says little; these say who writes it.
     */
    private const KNOWN = [
        'updraft' => ['UpdraftPlus', ['updraftplus'], []],
        'wpmudev_' => ['WPMU DEV', ['wpmudev-updates', 'wp-smushit', 'wp-smush-pro', 'hummingbird-performance', 'wp-hummingbird', 'defender-security', 'wp-defender', 'forminator', 'branda-white-labeling', 'smartcrawl-seo', 'wpmu-dev-seo', 'snapshot', 'beehive-analytics'], []],
        'wdev_logger' => ['WPMU DEV', ['wpmudev-updates', 'wp-smushit', 'wp-smush-pro', 'hummingbird-performance', 'wp-hummingbird', 'defender-security', 'wp-defender', 'forminator', 'branda-white-labeling', 'smartcrawl-seo', 'wpmu-dev-seo', 'snapshot', 'beehive-analytics'], []],
        'wphb_' => ['Hummingbird', ['hummingbird-performance', 'wp-hummingbird'], []],
        'wp_smush' => ['Smush', ['wp-smushit', 'wp-smush-pro'], []],
        'aiowps_' => ['All-In-One Security', ['all-in-one-wp-security-and-firewall'], []],
        'rank_math' => ['Rank Math', ['seo-by-rank-math', 'seo-by-rank-math-pro'], []],
        'litespeed_' => ['LiteSpeed Cache', ['litespeed-cache'], []],
        'tribe' => ['The Events Calendar', ['the-events-calendar', 'events-calendar-pro', 'event-tickets', 'event-tickets-plus'], []],
        'et_core_' => ['Elegant Themes', ['monarch', 'bloom', 'divi-builder'], ['Divi', 'Extra']],
        'et_builder' => ['Elegant Themes', ['monarch', 'bloom', 'divi-builder'], ['Divi', 'Extra']],
        'facebook_for_woocommerce' => ['Facebook for WooCommerce', ['facebook-for-woocommerce'], []],
        'validate_woopay' => ['WooPayments', ['woocommerce-payments'], []],
        'woocommerce_' => ['WooCommerce', ['woocommerce'], []],
        'wc_admin_' => ['WooCommerce', ['woocommerce'], []],
        'jetpack_' => ['Jetpack', ['jetpack', 'jetpack-boost', 'woocommerce-payments', 'woocommerce'], []],
        'wpseo' => ['Yoast SEO', ['wordpress-seo', 'wordpress-seo-premium'], []],
        'wpml' => ['WPML', ['sitepress-multilingual-cms', 'wpml-string-translation'], []],
        'update_wpml' => ['WPML', ['sitepress-multilingual-cms', 'wpml-string-translation'], []],
        'otgs_' => ['WPML', ['sitepress-multilingual-cms', 'wpml-string-translation'], []],
        'icl_' => ['WPML', ['sitepress-multilingual-cms', 'wpml-string-translation'], []],
        'wpacu_' => ['Asset CleanUp', ['wp-asset-clean-up', 'wp-asset-clean-up-pro'], []],
        'ai1wm_' => ['All-in-One WP Migration', ['all-in-one-wp-migration'], []],
        'trp_' => ['TranslatePress', ['translatepress-multilingual'], []],
        'run_weekly_partner_astra' => ['Astra', ['astra-sites', 'astra-addon'], ['astra']],
        'elementor' => ['Elementor', ['elementor', 'elementor-pro'], []],
    ];

    /** Folder words too common to say whose a hook is. */
    private const COMMON = ['admin', 'advanced', 'custom', 'easy', 'simple', 'smart', 'super', 'ultimate', 'wordpress', 'plugin', 'theme', 'cache', 'update', 'check', 'daily', 'weekly'];

    /**
     * @param array<string, array{name: string, active: bool}> $plugins installed plugins by folder
     * @param array<string, array{name: string, active: bool}> $themes  installed themes by folder
     * @return array{name: string, status: string}
     */
    public static function find(string $hook, array $plugins, array $themes): array
    {
        [$name, $slugs, $themeSlugs] = self::candidates($hook, $plugins);
        if ($slugs === [] && $themeSlugs === []) {
            return ['name' => '', 'status' => self::UNKNOWN];
        }
        $status = self::ABSENT;
        foreach ([[$slugs, $plugins], [$themeSlugs, $themes]] as [$want, $have]) {
            foreach ($want as $slug) {
                if (!isset($have[$slug])) {
                    continue;
                }
                if ($name === '' || $status === self::ABSENT) {
                    $name = (string) $have[$slug]['name'];
                }
                if (!empty($have[$slug]['active'])) {
                    return ['name' => (string) $have[$slug]['name'], 'status' => self::ACTIVE];
                }
                $status = self::INACTIVE;
            }
        }

        return ['name' => $name !== '' ? $name : (string) ($slugs[0] ?? $themeSlugs[0] ?? ''), 'status' => $status];
    }

    /**
     * @param array<string, array{name: string, active: bool}> $plugins
     * @return array{0: string, 1: list<string>, 2: list<string>} name, plugin folders, theme folders
     */
    private static function candidates(string $hook, array $plugins): array
    {
        $h = strtolower($hook);
        foreach (self::KNOWN as $prefix => [$name, $slugs, $themes]) {
            if (str_starts_with($h, $prefix)) {
                return [$name, $slugs, $themes];
            }
        }
        // Update checkers and usage trackers carry the plugin's folder in the hook name.
        if (preg_match('/^(?:puc_cron_check_updates[-_](?:theme-)?|fs_data_sync_|wpb_data_sync_)([a-z0-9][a-z0-9_-]*)$/', $h, $m) === 1) {
            $slug = $m[1];
            if (str_starts_with($hook, 'puc_cron_check_updates_theme-')) {
                return ['', [], [$slug]];
            }

            return ['', [$slug], [$slug]];
        }
        // A hook that starts with an installed plugin's folder (dashes as underscores), or with its first
        // word when that word is long and particular enough.
        foreach (array_keys($plugins) as $slug) {
            $slug = (string) $slug;
            $norm = str_replace('-', '_', strtolower($slug));
            $word = (string) strtok($norm, '_');
            if (self::startsWord($h, $norm) || (strlen($word) >= 6 && !in_array($word, self::COMMON, true) && self::startsWord($h, $word))) {
                return ['', [$slug], []];
            }
        }

        return ['', [], []];
    }

    private static function startsWord(string $hook, string $word): bool
    {
        return $word !== '' && str_starts_with($hook, $word) && (strlen($hook) === strlen($word) || in_array($hook[strlen($word)], ['_', '-', '/'], true));
    }
}
