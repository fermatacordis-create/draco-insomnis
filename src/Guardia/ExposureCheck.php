<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

defined('ABSPATH') || exit;

/**
 * What the site shows to the web (docs/adr/0005): Guardia asks the site itself, as a robot would.
 *
 * Every request goes to the site's own address with a signed header (X-Draco-Check: time and an
 * HMAC with the site's secret, valid one minute). Draco's firewall and anti-copy pace limit let it
 * through without logging or counting it, so a scan never puts the server's own address on the block
 * list; every other protection answers it as it would answer anyone. Only the first 8 KB of each
 * answer are read, and only to decide; nothing of what comes back is stored.
 */
final class ExposureCheck
{
    public const HEADER = 'X-Draco-Check';
    private const SERVER_KEY = 'HTTP_X_DRACO_CHECK';

    public static function token(int $ts): string
    {
        return $ts . '.' . hash_hmac('sha256', 'exposure-check|' . $ts, \DracoInsomnis\Plugin::secret());
    }

    /** True when this request is one of Guardia's own checks. */
    public static function fromScan(): bool
    {
        $token = isset($_SERVER[self::SERVER_KEY]) ? sanitize_text_field(wp_unslash((string) $_SERVER[self::SERVER_KEY])) : '';
        if ($token === '') {
            return false;
        }
        $ts = (int) strtok($token, '.');

        return abs(time() - $ts) <= 60 && hash_equals(self::token($ts), $token);
    }

    /**
     * One request to the site itself, no redirects followed.
     *
     * @return array{code: int, body: string, location: string, powered: string}|null null when the site could not be reached
     */
    public static function get(string $url, int $limit = Exposure::HEAD_BYTES): ?array
    {
        $res = wp_remote_get(add_query_arg('draco_check', (string) wp_rand(), $url), [
            'timeout' => 8, 'redirection' => 0, 'sslverify' => false, 'limit_response_size' => $limit,
            'user-agent' => 'Draco-Insomnis-Check', 'headers' => [self::HEADER => self::token(time()), 'Cache-Control' => 'no-cache'],
        ]);
        if (is_wp_error($res)) {
            return null;
        }

        return [
            'code' => (int) wp_remote_retrieve_response_code($res),
            'body' => substr((string) wp_remote_retrieve_body($res), 0, $limit),
            'location' => (string) wp_remote_retrieve_header($res, 'location'),
            'powered' => (string) wp_remote_retrieve_header($res, 'x-powered-by'),
        ];
    }

    /**
     * Runs every check; adds what is exposed to $items and $labels. Returns '' or why the site could not
     * be asked (then the kind is partial: known findings are not «gone»).
     *
     * @param array<string, array{fp: string, danger?: bool}> $items
     * @param array<string, string> $labels
     */
    public static function run(array &$items, array &$labels): string
    {
        $home = self::get(home_url('/'), Exposure::PAGE_BYTES);
        if ($home === null) {
            return __('the site could not be reached from itself (loopback requests are refused).', 'draco-insomnis');
        }
        foreach (self::targets() as $key => $t) {
            $found = $key === 'generator' ? Exposure::generator($home['body']) : ($key === 'x-powered-by' ? Exposure::poweredBy($home['powered']) : self::probe($t['check'], $key));
            if ($found === null || $found === false || $found === '') {
                continue;
            }
            $evidence = is_string($found) ? $found : $key;
            $id = Diff::EXPOSURE . '|' . $key;
            $items[$id] = ['fp' => Exposure::fingerprint($t['check'], $evidence), 'danger' => Exposure::dangerous($t['check'])];
            $labels[$id] = $key . ' · ' . ($t['check'] === Exposure::VERSION && is_string($found) ? $found : $t['label']);
        }

        return '';
    }

    /**
     * Asks once whether one finding is exposed now: true, false, or null when the site could not be asked.
     * The version checks answer the version string they see ('' when none).
     *
     * @return bool|string|null
     */
    public static function probe(string $check, string $key)
    {
        if ($check === Exposure::VERSION) {
            $home = self::get(home_url('/'), Exposure::PAGE_BYTES);

            return $home === null ? null : ($key === 'x-powered-by' ? Exposure::poweredBy($home['powered']) : Exposure::generator($home['body']));
        }
        if ($check === Exposure::GIT) {
            foreach (['.git/HEAD', '.git/config'] as $f) {
                $r = self::get(site_url('/' . $f));
                if ($r === null) {
                    return null;
                }
                if (Exposure::git($r['code'], $r['body'])) {
                    return true;
                }
            }

            return false;
        }
        if ($check === Exposure::USERS) {
            $r = $key === '?author=1' ? self::get(home_url('/?author=1')) : self::get(rest_url('wp/v2/users'));
            if ($r === null) {
                return null;
            }

            return $key === '?author=1' ? Exposure::authorRedirect($r['code'], $r['location']) : Exposure::restUsers($r['code'], $r['body']);
        }
        $r = self::get(self::url($key));
        if ($r === null) {
            return null;
        }
        $rules = [
            Exposure::ENV => static fn (array $r): bool => Exposure::env($r['code'], $r['body']),
            Exposure::README => static fn (array $r): bool => Exposure::readme($r['code'], $r['body']),
            Exposure::LISTING => static fn (array $r): bool => Exposure::listing($r['code'], $r['body']),
            Exposure::BACKUP => static fn (array $r): bool => Exposure::backup($r['code'], $r['body']),
        ];

        return isset($rules[$check]) ? $rules[$check]($r) : false;
    }

    /**
     * What is asked for, by key (a path relative to the WordPress folder for files and folders).
     *
     * @return array<string, array{check: string, label: string}>
     */
    public static function targets(): array
    {
        $t = [
            '.env' => ['check' => Exposure::ENV, 'label' => __('readable from the web (it usually holds passwords and keys)', 'draco-insomnis')],
            '.git/' => ['check' => Exposure::GIT, 'label' => __('readable from the web (the code and its history can be downloaded)', 'draco-insomnis')],
            'readme.html' => ['check' => Exposure::README, 'label' => __('served: it says the site runs WordPress', 'draco-insomnis')],
            '?author=1' => ['check' => Exposure::USERS, 'label' => __('sends visitors to the author page, which shows a login name', 'draco-insomnis')],
            'wp-json/wp/v2/users' => ['check' => Exposure::USERS, 'label' => __('lists the user names to anyone', 'draco-insomnis')],
            'generator' => ['check' => Exposure::VERSION, 'label' => ''],
            'x-powered-by' => ['check' => Exposure::VERSION, 'label' => ''],
        ];
        $up = wp_upload_dir(null, false);
        $rel = self::relative((string) ($up['basedir'] ?? ''));
        if ($rel !== '') {
            $t[$rel . '/'] = ['check' => Exposure::LISTING, 'label' => __('lists its files to anyone', 'draco-insomnis')];
            if (is_dir((string) $up['basedir'] . '/' . gmdate('Y/m'))) {
                $t[$rel . '/' . gmdate('Y/m') . '/'] = ['check' => Exposure::LISTING, 'label' => __('lists its files to anyone', 'draco-insomnis')];
            }
        }
        $readme = self::ownReadme();
        if ($readme !== '') {
            $t[$readme] = ['check' => Exposure::README, 'label' => __('served: the readme files of plugins and themes say which ones the site runs, and their versions', 'draco-insomnis')];
        }
        foreach (self::copies() as $copy => $size) {
            /* translators: %s: file size */
            $t[$copy] = ['check' => Exposure::BACKUP, 'label' => sprintf(__('%s, anyone can download it', 'draco-insomnis'), size_format($size))];
        }

        return $t;
    }

    /**
     * Draco's own readme.txt relative to the WordPress folder, or '' (no readme, or the plugin is not
     * reached through that folder). It stands for every plugin's and theme's readme: if it is served,
     * so are theirs.
     */
    public static function ownReadme(): string
    {
        if (!defined('DRACO_INSOMNIS_FILE') || !is_file(dirname((string) DRACO_INSOMNIS_FILE) . '/readme.txt')) {
            return '';
        }
        $file = (string) wp_parse_url(plugins_url('readme.txt', (string) DRACO_INSOMNIS_FILE), PHP_URL_PATH);
        $base = trailingslashit((string) wp_parse_url(site_url('/'), PHP_URL_PATH));
        $rel = str_starts_with($file, $base) ? rawurldecode(substr($file, strlen($base))) : '';

        return $rel !== '' && Exposure::pluginReadme($rel) && BlockRules::rule($rel) !== null ? $rel : '';
    }

    /** The address of a path relative to the WordPress folder. */
    public static function url(string $rel): string
    {
        return site_url('/' . implode('/', array_map('rawurlencode', explode('/', $rel))));
    }

    /**
     * Files that look like copies, in the WordPress folder and in wp-content (not deeper).
     *
     * @return array<string, int> path relative to the WordPress folder => size
     */
    public static function copies(): array
    {
        $out = [];
        foreach (['', self::relative((string) WP_CONTENT_DIR)] as $i => $base) {
            if ($i === 1 && $base === '') {
                continue; // wp-content outside the WordPress folder: not reached through it
            }
            $dir = untrailingslashit(wp_normalize_path(ABSPATH)) . ($base !== '' ? '/' . $base : '');
            foreach (is_dir($dir) ? (array) scandir($dir) : [] as $name) {
                $name = (string) $name;
                $path = $dir . '/' . $name;
                if ($name === '.' || $name === '..' || !Exposure::backupName($name) || !is_file($path) || is_link($path)) {
                    continue;
                }
                $out[($base !== '' ? $base . '/' : '') . $name] = (int) filesize($path);
                if (count($out) >= Exposure::MAX_BACKUPS) {
                    return $out;
                }
            }
        }

        return $out;
    }

    /** A folder relative to the WordPress folder, '' for the folder itself or one outside it. */
    private static function relative(string $dir): string
    {
        $root = untrailingslashit(wp_normalize_path(ABSPATH));
        $dir = untrailingslashit(wp_normalize_path($dir));

        return str_starts_with($dir, $root . '/') ? substr($dir, strlen($root) + 1) : '';
    }
}
