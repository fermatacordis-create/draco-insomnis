<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

defined('ABSPATH') || exit;

/**
 * What Guardia watches on this WordPress, as «kind|key» => fingerprint (docs/adr/0001).
 *
 * Read only: nothing here changes a file, an option or a user. A scan is a job: start() lists the cheap
 * kinds at once and the files to read; advance() reads files until a deadline, so a scheduled scan can
 * go on in the next request where the last one stopped.
 *
 * @phpstan-type Job array{started: int, items: array<string, array{fp: string, danger?: bool, quiet?: bool}>, labels: array<string, string>,
 *     partial: array<string, string>, truncated: bool, core: array{i: int, modified: array<string, string>}|null,
 *     uploads: array{base: string, files: list<string>, i: int},
 *     plugins?: array{list: list<array{slug: string, version: string, file: string}>, i: int, unchecked: list<string>, compared?: list<string>}}
 */
final class Inventory
{
    /** PHP files looked at inside uploads, at most (a hacked site can have thousands: the screen says so). */
    public const MAX_UPLOAD_FILES = 5000;
    /** Bytes of each uploads PHP file read to look for dangerous calls. */
    private const SNIFF = 262144;
    private const PHP_EXT = UploadsRules::PHP_NAME;

    /** @return Job */
    public static function start(): array
    {
        $labels = [];
        $items = self::admins($labels) + self::plugins($labels) + self::muPlugins($labels) + self::dropins($labels) + self::critical($labels) + self::cron($labels)
            + self::versions($labels) + DbClean::items($labels); // docs/adr/0004: code injected into posts and widgets, and the site's address
        $job = ['started' => time(), 'items' => $items, 'labels' => $labels, 'partial' => [], 'truncated' => false, 'core' => null, 'uploads' => ['base' => '', 'files' => [], 'i' => 0]];
        if (CoreFiles::sums() === null) {
            $job['partial'][Diff::CORE] = CoreFiles::error();
        } else {
            $job['core'] = ['i' => 0, 'modified' => []];
        }
        // docs/adr/0004: every installed plugin in a folder, compared one at a time in advance().
        $job['plugins'] = ['list' => PluginCheck::plugins(), 'i' => 0, 'unchecked' => []];
        // docs/adr/0011, 0012: every installed theme, one at a time; then the pages as a visitor gets them.
        $job['themes'] = ['list' => ThemeCheck::themes(), 'i' => 0, 'unchecked' => []];
        $job['page'] = false;
        // docs/adr/0005: what the site shows to the web, asked once per scan, after the files.
        $job['exposure'] = false;
        self::listUploads($job);

        return $job;
    }

    /**
     * Plugin files against wordpress.org, one plugin at a time (docs/adr/0004). A plugin whose
     * checksums could not be read makes the kind partial, so its known findings are not «gone».
     *
     * @param Job $job
     */
    private static function advancePlugins(array &$job, float $deadline): bool
    {
        $pl = &$job['plugins'];
        $count = count($pl['list']);
        while ($pl['i'] < $count) {
            if (microtime(true) > $deadline) {
                return false;
            }
            $p = $pl['list'][$pl['i']++];
            $sums = PluginCheck::sums($p['slug'], $p['version']);
            if ($sums === PluginCheck::UNKNOWN) {
                $pl['unchecked'][] = $p['slug'];
            } elseif (is_string($sums)) {
                $job['partial'][Diff::PLUGIN_FILE] = $sums;
            } else {
                PluginCheck::compare($p['slug'], $sums, $job['items'], $job['labels']);
                $pl['compared'][] = $p['slug'];
            }
        }

        return true;
    }

    /**
     * Theme files, one theme at a time (docs/adr/0011): against the release when wordpress.org has it,
     * by their own content otherwise. A release that could not be read makes the kind partial.
     *
     * @param Job $job
     */
    private static function advanceThemes(array &$job, float $deadline): bool
    {
        $th = &$job['themes'];
        $count = count($th['list']);
        while ($th['i'] < $count) {
            if (microtime(true) > $deadline) {
                return false;
            }
            $t = $th['list'][$th['i']++];
            $active = (bool) ($t['active'] ?? true); // a job saved by 0.3.2 lists only active themes
            $sums = ThemeCheck::sums($t['slug'], $t['version']);
            if ($sums === ThemeCheck::UNKNOWN) {
                $th['unchecked'][] = $t['slug'];
                ThemeCheck::compare($t['slug'], null, $job['items'], $job['labels'], $active);
            } elseif (is_string($sums)) {
                $job['partial'][Diff::THEME_FILE] = $sums;
            } else {
                ThemeCheck::compare($t['slug'], $sums, $job['items'], $job['labels'], $active);
                $th['compared'][] = $t['slug'];
            }
        }

        return true;
    }

    /**
     * Reads files until $deadline (microtime). True when the job has nothing left to read.
     *
     * @param Job $job
     */
    public static function advance(array &$job, float $deadline): bool
    {
        if ($job['core'] !== null && !self::advanceCore($job, $deadline)) {
            return false;
        }
        // A job saved by an older version has no plugin list: it simply does not check plugins this time.
        if (isset($job['plugins']) && !self::advancePlugins($job, $deadline)) {
            return false;
        }
        if (isset($job['themes']) && !self::advanceThemes($job, $deadline)) {
            return false;
        }
        // docs/adr/0012: each page as three devices, one read at a time (a job of 0.3.2 has «false» here).
        if (isset($job['page']) && $job['page'] !== true) {
            if (microtime(true) > $deadline) {
                return false;
            }
            if (!is_array($job['page'])) {
                $job['page'] = PageCheck::start();
            }
            $why = PageCheck::step($job['page'], $job['items'], $job['labels'], $deadline);
            if ($why === null) {
                return false;
            }
            if ($why !== '') {
                $job['partial'][Diff::PAGE] = $why;
            } else {
                ThirdParties::seen((array) $job['page']['third']);
            }
            $job['page'] = true;
        }
        if (isset($job['exposure']) && $job['exposure'] === false) {
            if (microtime(true) > $deadline) {
                return false;
            }
            $why = ExposureCheck::run($job['items'], $job['labels']);
            if ($why !== '') {
                $job['partial'][Diff::EXPOSURE] = $why;
            }
            $job['exposure'] = true;
        }
        $up = &$job['uploads'];
        $count = count($up['files']);
        while ($up['i'] < $count) {
            if (microtime(true) > $deadline) {
                return false;
            }
            $rel = $up['files'][$up['i']++];
            $path = $up['base'] . '/' . $rel;
            if (!is_file($path)) {
                continue; // gone since the list was made: not seen
            }
            $id = Diff::UPLOAD_PHP . '|' . $rel;
            $job['items'][$id] = self::file($path, true);
            $job['labels'][$id] = $rel . ' · ' . size_format((int) filesize($path));
        }

        return true;
    }

    /**
     * Core files, a slice at a time; once all are hashed, the deviations join the items.
     *
     * @param Job $job
     */
    private static function advanceCore(array &$job, float $deadline): bool
    {
        $sums = CoreFiles::sums();
        if ($sums === null) {
            $job['partial'][Diff::CORE] = CoreFiles::error();
            $job['core'] = null;

            return true;
        }
        $root = wp_normalize_path(ABSPATH);
        $paths = array_keys($sums);
        $count = count($paths);
        $core = &$job['core'];
        while ($core['i'] < $count) {
            if (microtime(true) > $deadline) {
                return false;
            }
            $path = (string) $paths[$core['i']++];
            if (str_starts_with($path, 'wp-content/') || !is_file($root . $path)) {
                continue;
            }
            $md5 = (string) md5_file($root . $path);
            if ($md5 !== $sums[$path]) {
                $core['modified'][$path] = $md5;
            }
        }
        // Only the differing files are kept between requests: deviations() skips the rest anyway.
        $php = CoreFiles::phpFiles($root);
        $heads = [];
        foreach ($php as $p) {
            if (!isset($sums[$p]) && CoreFiles::watched($p)) {
                $h = @file_get_contents($root . $p, false, null, 0, 4096);
                if (is_string($h)) {
                    $heads[$p] = $h;
                }
            }
        }
        foreach (CoreFiles::deviations($sums, $core['modified'], $php, $heads) as $id => $item) {
            $job['items'][$id] = $item;
            $job['labels'][$id] = Diff::keyOf($id) . ' · ' . ($item['fp'] === 'extra' ? __('not part of WordPress', 'draco-insomnis') : __('modified', 'draco-insomnis'));
        }
        $job['core'] = null;

        return true;
    }

    /** @param Job $job */
    private static function listUploads(array &$job): void
    {
        $up = wp_upload_dir(null, false);
        $base = wp_normalize_path((string) $up['basedir']);
        if ($base === '' || !is_dir($base)) {
            return;
        }
        $job['uploads']['base'] = untrailingslashit($base);
        try {
            $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($base, \FilesystemIterator::SKIP_DOTS));
            foreach ($it as $f) {
                if (!$f->isFile() || preg_match(self::PHP_EXT, $f->getFilename()) !== 1) {
                    continue;
                }
                if (count($job['uploads']['files']) >= self::MAX_UPLOAD_FILES) {
                    $job['truncated'] = true;
                    $job['partial'][Diff::UPLOAD_PHP] = 'truncated';
                    break;
                }
                $job['uploads']['files'][] = ltrim(substr(wp_normalize_path($f->getPathname()), strlen(untrailingslashit($base))), '/');
            }
        } catch (\Throwable) {
            // An unreadable folder: what was listed so far is read, the rest is not «gone».
            $job['partial'][Diff::UPLOAD_PHP] = 'unreadable';
        }
    }

    /**
     * @param array<string, string> $labels
     * @return array<string, array{fp: string}> by login: a deleted and re-created account keeps its login, not its ID
     */
    private static function admins(array &$labels): array
    {
        $out = [];
        foreach (get_users(['role' => 'administrator', 'fields' => ['user_login', 'user_email', 'user_registered']]) as $u) {
            $id = Diff::ADMIN . '|' . strtolower((string) $u->user_login);
            $out[$id] = ['fp' => hash('sha256', strtolower((string) $u->user_email))];
            $labels[$id] = (string) $u->user_login . ' · ' . (string) $u->user_registered;
        }

        return $out;
    }

    /**
     * @param array<string, string> $labels
     * @return array<string, array{fp: string}> fingerprint = version (an update is not an alert)
     */
    private static function plugins(array &$labels): array
    {
        if (!function_exists('get_plugins')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }
        $all = get_plugins();
        $out = [];
        foreach ((array) get_option('active_plugins', []) as $file) {
            $file = (string) $file;
            $id = Diff::PLUGIN . '|' . $file;
            $out[$id] = ['fp' => (string) ($all[$file]['Version'] ?? '')];
            $labels[$id] = (string) ($all[$file]['Name'] ?? $file) . ' ' . (string) ($all[$file]['Version'] ?? '');
        }

        return $out;
    }

    /**
     * @param array<string, string> $labels
     * @return array<string, array{fp: string}> the installed WordPress and themes (docs/adr/0024): fingerprint = version
     */
    private static function versions(array &$labels): array
    {
        $wp = (string) $GLOBALS['wp_version'];
        $out = [Origin::CORE_ID => ['fp' => $wp]];
        $labels[Origin::CORE_ID] = 'WordPress ' . $wp;
        foreach (wp_get_themes() as $slug => $theme) {
            $id = Origin::themeId((string) $slug);
            $out[$id] = ['fp' => (string) $theme->get('Version')];
            $labels[$id] = (string) $theme->get('Name') . ' ' . (string) $theme->get('Version');
        }

        return $out;
    }

    /**
     * @param array<string, string> $labels
     * @return array<string, array{fp: string, danger?: bool, quiet?: bool}> every file and folder in mu-plugins
     */
    private static function muPlugins(array &$labels): array
    {
        $out = [];
        $dir = defined('WPMU_PLUGIN_DIR') ? (string) WPMU_PLUGIN_DIR : WP_CONTENT_DIR . '/mu-plugins';
        foreach (is_dir($dir) ? (array) scandir($dir) : [] as $name) {
            $name = (string) $name;
            if ($name === '.' || $name === '..') {
                continue;
            }
            $path = $dir . '/' . $name;
            $id = Diff::MU_PLUGIN . '|' . $name;
            $out[$id] = is_dir($path) ? ['fp' => 'folder'] : self::file($path, false);
            $labels[$id] = $name . (is_dir($path) ? '/' : '');
        }

        return $out;
    }

    /**
     * @param array<string, string> $labels
     * @return array<string, array{fp: string, danger: bool}>
     */
    private static function dropins(array &$labels): array
    {
        $out = [];
        if (!function_exists('_get_dropins')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }
        foreach (array_keys(_get_dropins()) as $name) {
            $path = WP_CONTENT_DIR . '/' . $name;
            if (is_file($path)) {
                $id = Diff::DROPIN . '|' . $name;
                $out[$id] = self::file($path, false);
                $labels[$id] = $name;
            }
        }

        return $out;
    }

    /**
     * @param array<string, string> $labels
     * @return array<string, array{fp: string}>
     */
    private static function critical(array &$labels): array
    {
        $out = [];
        $config = is_file(ABSPATH . 'wp-config.php') ? ABSPATH . 'wp-config.php' : dirname(ABSPATH) . '/wp-config.php';
        foreach (['wp-config.php' => $config, '.htaccess' => ABSPATH . '.htaccess', 'index.php' => ABSPATH . 'index.php', '.user.ini' => ABSPATH . '.user.ini'] as $name => $path) {
            if (is_file($path)) {
                $id = Diff::CRITICAL . '|' . $name;
                // Not «danger» for these: wp-config.php legitimately defines and calls things.
                $out[$id] = ['fp' => (string) hash_file('sha256', $path)];
                $labels[$id] = $name;
            }
        }

        return $out;
    }

    /**
     * @param array<string, string> $labels
     * @return array<string, array{fp: string}> scheduled hooks that no loaded code handles
     */
    private static function cron(array &$labels): array
    {
        $out = [];
        $owners = null;
        foreach ((array) _get_cron_array() as $events) {
            foreach (array_keys((array) $events) as $hook) {
                $hook = (string) $hook;
                if ($hook === '' || has_action($hook)) {
                    continue;
                }
                $owners ??= self::installed();
                $owner = CronOwner::find($hook, $owners[0], $owners[1]);
                // An active plugin that adds its handler only when it needs it: the task has code.
                if ($owner['status'] === CronOwner::ACTIVE) {
                    continue;
                }
                $id = Diff::CRON . '|' . $hook;
                $out[$id] = ['fp' => ''];
                $labels[$id] = self::cronLabel($hook, $owner);
            }
        }

        return $out;
    }

    /**
     * «UpdraftPlus (not installed) · updraft_backup»: the tasks of one plugin sort together.
     *
     * @param array{name: string, status: string} $owner
     */
    public static function cronLabel(string $hook, array $owner): string
    {
        if ($owner['name'] === '') {
            return $hook;
        }
        if ($owner['status'] === CronOwner::INACTIVE) {
            /* translators: %s: plugin or theme name */
            return sprintf(__('%s (switched off)', 'draco-insomnis'), $owner['name']) . ' · ' . $hook;
        }

        /* translators: %s: plugin or theme name */
        return sprintf(__('%s (not installed)', 'draco-insomnis'), $owner['name']) . ' · ' . $hook;
    }

    /** @return array{0: array<string, array{name: string, active: bool}>, 1: array<string, array{name: string, active: bool}>} plugins and themes by folder */
    private static function installed(): array
    {
        if (!function_exists('get_plugins')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }
        $active = array_merge((array) get_option('active_plugins', []), array_keys((array) get_site_option('active_sitewide_plugins', [])));
        $plugins = [];
        foreach ((array) get_plugins() as $file => $data) {
            $slug = (string) strtok((string) $file, '/');
            $on = in_array($file, $active, true);
            if (!isset($plugins[$slug]) || $on) {
                $plugins[$slug] = ['name' => (string) ($data['Name'] ?? $slug), 'active' => $on];
            }
        }
        $themes = [];
        $current = [(string) get_stylesheet(), (string) get_template()];
        foreach (wp_get_themes() as $slug => $theme) {
            $themes[(string) $slug] = ['name' => (string) $theme->get('Name'), 'active' => in_array((string) $slug, $current, true)];
        }

        return [$plugins, $themes];
    }

    /**
     * A file's fingerprint; with $sniff, whether it holds dangerous calls. Only for uploads: legitimate
     * mu-plugins and drop-ins may use those functions, and flagging them would only be noise.
     *
     * Quiet: a file that cannot do anything (CoreFiles::harmless), reported as a note.
     *
     * @return array{fp: string, danger: bool, quiet: bool}
     */
    private static function file(string $path, bool $sniff): array
    {
        $fp = (string) @hash_file('sha256', $path);
        $danger = false;
        $quiet = false;
        if ($sniff && preg_match(self::PHP_EXT, basename($path)) === 1) {
            $head = @file_get_contents($path, false, null, 0, self::SNIFF);
            $danger = is_string($head) && Diff::dangerous($head);
            $quiet = !$danger && is_string($head) && CoreFiles::harmless(basename($path), $head);
        }

        return ['fp' => $fp, 'danger' => $danger, 'quiet' => $quiet];
    }
}
