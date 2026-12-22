<?php

declare(strict_types=1);

namespace DracoInsomnis;

defined('ABSPATH') || exit;

/**
 * The translations of the plugin behind those of WordPress.org.
 *
 * WordPress loads one file per language, and a language pack from WordPress.org takes the place of the
 * file that comes with the plugin: a text that nobody has translated there yet was shown in English,
 * though the plugin has it. WordPress looks for each text in every loaded file, in order, so the
 * plugin's own file is added after the pack: the pack wins, and the plugin fills what it lacks.
 */
final class Languages
{
    private const DOMAIN = 'draco-insomnis';

    private static bool $loading = false;

    public static function register(): void
    {
        self::path();
        add_filter('override_load_textdomain', [self::class, 'load'], 20, 4);
    }

    /**
     * Tells WordPress where the plugin's own files are: it looks there after the language packs, when a text
     * is first needed. It is what load_plugin_textdomain() does, which WordPress.org discourages for the
     * plugins it hosts; so the package from WordPress.org carries the plugin's languages too.
     */
    public static function path(): void
    {
        global $wp_textdomain_registry;
        if ($wp_textdomain_registry instanceof \WP_Textdomain_Registry) {
            $wp_textdomain_registry->set_custom_path(self::DOMAIN, DRACO_INSOMNIS_DIR . 'languages');
        }
    }

    /**
     * override_load_textdomain: true when both files are loaded here; what came in, for WordPress to go on.
     *
     * @param mixed $override
     * @param mixed $domain
     * @param mixed $mofile
     * @param mixed $locale
     * @return mixed
     */
    public static function load($override, $domain, $mofile, $locale = null)
    {
        if (self::$loading || $override || $domain !== self::DOMAIN || !is_string($mofile)) {
            return $override;
        }
        $locale = is_string($locale) && $locale !== '' ? $locale : determine_locale();
        $own = self::file($locale);
        if ($own === '' || str_starts_with(wp_normalize_path($mofile), wp_normalize_path(dirname($own)))) {
            return $override;
        }
        self::$loading = true;
        try {
            $loaded = load_textdomain($domain, $mofile, $locale);
        } finally {
            self::$loading = false;
        }
        if (!$loaded) {
            return $override;
        }
        // Not load_textdomain() again: WordPress would then remember the plugin's folder as the place of this
        // language, and forget the pack after a change of language in the same request.
        \WP_Translation_Controller::get_instance()->load_file($own, $domain, $locale);

        return true;
    }

    /** The plugin's own file for a language, or '' when it has none. */
    private static function file(string $locale): string
    {
        $file = DRACO_INSOMNIS_DIR . 'languages/' . self::DOMAIN . '-' . (string) preg_replace('/[^A-Za-z0-9_@-]/', '', $locale) . '.l10n.php';

        return is_file($file) ? $file : '';
    }
}
