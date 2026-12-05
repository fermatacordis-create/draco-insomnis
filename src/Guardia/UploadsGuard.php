<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

defined('ABSPATH') || exit;

/**
 * Keeps UploadsRules' section in the media folder's .htaccess, on by default (5-dic-2026).
 *
 * Every write keeps a copy of the previous .htaccess (in the quarantine folder), and is undone at once
 * when the server does not obey, the home page stops answering or a picture of the site stops loading.
 * Whether the server obeys is checked with real requests to harmless probes: .php files with no PHP in
 * them (plain text), in the media folder and in this month's folder, plus a .php.jpg; all must answer 403. The section is written by a scheduled event a minute after
 * an administrator or WP-Cron notices it is missing, so no visitor waits for the check; it is tried
 * again a day later when the server did not obey.
 */
final class UploadsGuard
{
    public const OPTION = 'draco_guardia_uploads_php';
    public const OPTION_STATUS = 'draco_guardia_uploads_status';
    public const HOOK = 'draco_guardia_uploads_rule';

    public const OK = 'ok';
    public const OFF = 'off';
    public const NO_WRITE = 'no_write';
    public const NOT_EFFECTIVE = 'not_effective';
    public const SITE_DOWN = 'site_down';
    public const MEDIA_DOWN = 'media_down';

    /** Rounds of requests to the probes, a second apart: LiteSpeed obeys in each folder up to ~5 s later. */
    private const CHECKS = 20;
    /** Rounds in a row in which every probe answered 403. */
    private const STEADY = 3;
    private const KEEP_BACKUPS = 5;

    public static function register(): void
    {
        add_action(self::HOOK, [self::class, 'ensure']);
        add_action('init', [self::class, 'schedule']);
    }

    public static function enabled(): bool
    {
        return get_option(self::OPTION, 'yes') === 'yes';
    }

    /** @return array{state: string, at: int} what the last write or check found */
    public static function status(): array
    {
        $s = get_option(self::OPTION_STATUS, []);

        return ['state' => (string) (is_array($s) ? ($s['state'] ?? '') : ''), 'at' => (int) (is_array($s) ? ($s['at'] ?? 0) : 0)];
    }

    public static function htaccess(): string
    {
        $up = wp_upload_dir(null, false);

        return wp_normalize_path(trailingslashit((string) $up['basedir'])) . '.htaccess';
    }

    /** True when the media folder's .htaccess holds the section. */
    public static function present(): bool
    {
        $file = self::htaccess();

        return is_file($file) && UploadsRules::has((string) file_get_contents($file));
    }

    /**
     * On admin screens and WP-Cron only: when the section should be there and is not (first run, or
     * something rewrote the file), the write is scheduled a minute later. A server that did not obey
     * is asked again after a day.
     */
    public static function schedule(): void
    {
        if (!is_admin() && !wp_doing_cron()) {
            return;
        }
        if (!self::enabled() || wp_next_scheduled(self::HOOK) !== false || self::present()) {
            return;
        }
        $s = self::status();
        if (in_array($s['state'], [self::NOT_EFFECTIVE, self::NO_WRITE, self::SITE_DOWN, self::MEDIA_DOWN], true) && $s['at'] > time() - DAY_IN_SECONDS) {
            return;
        }
        wp_schedule_single_event(time() + MINUTE_IN_SECONDS, self::HOOK);
    }

    /** What the switch says: the section written and checked, or taken out. */
    public static function ensure(): string
    {
        return self::enabled() ? self::apply() : self::remove();
    }

    /** Switches it on or off from Integrity, now. */
    public static function set(bool $on): string
    {
        update_option(self::OPTION, $on ? 'yes' : 'no', false);
        wp_clear_scheduled_hook(self::HOOK);

        return self::ensure();
    }

    public static function apply(): string
    {
        $file = self::htaccess();
        $dir = dirname($file);
        if (!is_dir($dir) || (is_file($file) && !wp_is_writable($file)) || (!is_file($file) && !wp_is_writable($dir))) {
            return self::remember(self::NO_WRITE);
        }
        $existed = is_file($file);
        $before = $existed ? (string) file_get_contents($file) : '';
        $want = UploadsRules::apply($before);
        $picture = self::picture();
        $pictureBefore = $picture !== '' ? self::code($picture) : 0;
        if ($want !== $before) {
            if ($before !== '') {
                self::backup($before);
            }
            if (!self::write($file, $want)) {
                return self::remember(self::NO_WRITE);
            }
        }
        $state = self::check($picture, $pictureBefore);
        if ($state !== self::OK) {
            self::restore($file, $before, $existed);
        }

        return self::remember($state);
    }

    public static function remove(): string
    {
        $file = self::htaccess();
        if (!is_file($file)) {
            return self::remember(self::OFF);
        }
        $before = (string) file_get_contents($file);
        if (!UploadsRules::has($before)) {
            return self::remember(self::OFF);
        }
        if (!wp_is_writable($file)) {
            return self::remember(self::NO_WRITE);
        }
        self::backup($before);
        $rest = UploadsRules::strip($before);
        if ($rest === '') {
            wp_delete_file($file);
        } else {
            self::write($file, $rest);
        }

        return self::remember(self::OFF);
    }

    /** The probe answers 403, the home page still answers, and a picture that loaded still loads. */
    private static function check(string $picture, int $pictureBefore): string
    {
        $probes = self::probes();
        if ($probes === null) {
            return self::NO_WRITE;
        }
        // LiteSpeed's workers each read the changed .htaccess on their own, some seconds apart (lab,
        // 5-dic-2026): one 403 proves little, so every probe must answer 403 several rounds in a row.
        $steady = 0;
        for ($i = 0; $i < self::CHECKS && $steady < self::STEADY; $i++) {
            if ($i > 0) {
                sleep(1);
            }
            $all = true;
            foreach ($probes as $url) {
                if (self::code(add_query_arg('draco', (string) wp_rand(), $url)) !== 403) {
                    $all = false;
                    break;
                }
            }
            $steady = $all ? $steady + 1 : 0;
        }
        foreach (array_keys($probes) as $file) {
            wp_delete_file($file);
        }
        if ($steady < self::STEADY) {
            return self::NOT_EFFECTIVE;
        }
        $home = self::code(home_url('/'), 3);
        if ($home === 0 || $home >= 500) {
            return self::SITE_DOWN;
        }
        if ($pictureBefore === 200 && self::code($picture) !== 200) {
            return self::MEDIA_DOWN;
        }

        return self::OK;
    }

    /**
     * Harmless probes: a .php in the media folder, another in this month's folder and a double
     * extension (.php.jpg) there. Plain text, no PHP tag: if the server ran one anyway, it would only
     * print this line.
     *
     * @return array<string, string>|null file => URL, or null when they cannot be written
     */
    private static function probes(): ?array
    {
        $up = wp_upload_dir();
        $base = wp_normalize_path(trailingslashit((string) $up['basedir']));
        $month = wp_normalize_path(trailingslashit((string) $up['path']));
        $name = 'draco-probe-' . wp_generate_password(12, false, false);
        $want = [$base . $name . '.php' => trailingslashit((string) $up['baseurl']) . $name . '.php'];
        if ($month !== $base && is_dir($month)) {
            $url = trailingslashit((string) $up['url']);
            $want[$month . $name . '.php'] = $url . $name . '.php';
            $want[$month . $name . '.php.jpg'] = $url . $name . '.php.jpg';
        }
        $made = [];
        foreach ($want as $file => $url) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- a probe in uploads, removed at once: it must be there to test the section
            if (@file_put_contents($file, "Draco Insomnis: uploads check. This file is removed at once.\n") === false) {
                foreach (array_keys($made) as $done) {
                    wp_delete_file($done);
                }

                return null;
            }
            $made[$file] = $url;
        }

        return $made;
    }

    /** The newest picture in the media library, to check that media still loads. */
    private static function picture(): string
    {
        $ids = get_posts(['post_type' => 'attachment', 'post_status' => 'inherit', 'post_mime_type' => 'image', 'numberposts' => 1, 'fields' => 'ids', 'orderby' => 'ID', 'order' => 'DESC', 'suppress_filters' => true]);
        $url = $ids !== [] ? wp_get_attachment_url((int) $ids[0]) : false;

        return is_string($url) ? $url : '';
    }

    private static function code(string $url, int $redirects = 0): int
    {
        return (int) wp_remote_retrieve_response_code(wp_remote_get($url, ['timeout' => 15, 'redirection' => $redirects, 'sslverify' => false]));
    }

    private static function remember(string $state): string
    {
        update_option(self::OPTION_STATUS, ['state' => $state, 'at' => time()], false);

        return $state;
    }

    private static function write(string $file, string $content): bool
    {
        $mtime = is_file($file) ? (int) filemtime($file) : 0;
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- WP_Filesystem may ask for FTP credentials
        if (@file_put_contents($file, $content, LOCK_EX) === false) {
            return false;
        }
        self::newMtime($file, $mtime);

        return true;
    }

    /** Puts the .htaccess back as it was (or removes it, if there was none). */
    private static function restore(string $file, string $before, bool $existed): void
    {
        if ($existed) {
            self::write($file, $before);
        } else {
            wp_delete_file($file);
        }
    }

    /** LiteSpeed notices a changed .htaccess by its modification time, in whole seconds (see Block). */
    private static function newMtime(string $file, int $before): void
    {
        clearstatcache(true, $file);
        if ($before > 0 && (int) filemtime($file) <= $before) {
            sleep(1);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_touch -- only the time changes
            @touch($file, max(time(), $before + 1));
            clearstatcache(true, $file);
        }
    }

    /** Keeps the last few copies of the media folder's .htaccess in the quarantine folder. */
    private static function backup(string $content): void
    {
        $dir = Quarantine::dir();
        if ($dir === '') {
            return;
        }
        $name = $dir . '/uploads-htaccess-' . gmdate('Ymd-His') . '-' . substr(md5($content), 0, 8) . '.bak';
        // phpcs:disable WordPress.WP.AlternativeFunctions -- see Quarantine::prepare()
        @file_put_contents($name, $content);
        @chmod($name, 0600);
        $all = (array) glob($dir . '/uploads-htaccess-*.bak');
        sort($all);
        foreach (array_slice($all, 0, max(0, count($all) - self::KEEP_BACKUPS)) as $old) {
            @unlink((string) $old);
        }
        // phpcs:enable
    }
}
