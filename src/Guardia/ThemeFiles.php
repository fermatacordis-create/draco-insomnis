<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

/**
 * Theme files (docs/adr/0011), without WordPress.
 *
 * wordpress.org publishes no checksums for themes, only the ZIP of each release
 * (downloads.wordpress.org/theme/<slug>.<version>.zip). Draco reads that ZIP once per release and keeps
 * the SHA-256 of each file, which then work as the plugins' checksums: a code file whose content differs
 * is «modified», a PHP file the release does not have is «extra».
 *
 * A theme wordpress.org does not have (premium, made for the site, a child theme) cannot be compared with
 * anything: its code files are watched instead, and any change after the baseline is a finding («own»).
 */
final class ThemeFiles
{
    public const ZIP = 'https://downloads.wordpress.org/theme/';
    /** The fingerprint prefix of a watched file of a theme that is not on wordpress.org. */
    public const OWN = 'own:';
    /** A theme's code: what PHP or a browser runs, and the HTML templates of block themes, which can carry a <script>. */
    private const CODE = '/(\.(php\d?|phtml|phar|pht|js|html?)|(^|\/)\.htaccess)$/i';

    /** True for the theme files whose changes Guardia reports. */
    public static function checked(string $path): bool
    {
        return preg_match(self::CODE, $path) === 1;
    }

    /** Where the ZIP of one release is, or '' for anything that is not a plain slug and version. */
    public static function zipUrl(string $slug, string $version): string
    {
        if (preg_match('/^[a-z0-9][a-z0-9._-]{0,99}$/', $slug) !== 1 || preg_match('/^[0-9A-Za-z][0-9A-Za-z.+_-]{0,39}$/', $version) !== 1) {
            return '';
        }

        return self::ZIP . $slug . '.' . $version . '.zip';
    }

    /**
     * The files of a release ZIP as checksums: entries inside «<slug>/», relative to it.
     *
     * @param array<string, string> $entries name in the ZIP => SHA-256 of its content
     * @return array<string, list<string>>|null path => [SHA-256]; null when the ZIP is not this theme's
     */
    public static function sums(array $entries, string $slug): ?array
    {
        $files = [];
        $prefix = $slug . '/';
        foreach ($entries as $name => $sha) {
            $name = (string) $name;
            $sha = strtolower((string) $sha);
            if (!str_starts_with($name, $prefix) || str_ends_with($name, '/') || preg_match('/^[a-f0-9]{64}$/', $sha) !== 1) {
                continue;
            }
            $path = substr($name, strlen($prefix));
            if ($path !== '' && QuarantineEntry::safeKey($path)) {
                $files[$path] = [$sha];
            }
        }

        return $files !== [] ? $files : null;
    }

    /** The checksums kept on disk for one release, from what keep() wrote; null when it is not readable. @return array<string, list<string>>|null */
    public static function parse(string $json, string $slug): ?array
    {
        $d = json_decode($json, true);
        if (!is_array($d) || ($d['theme'] ?? '') !== $slug || !is_array($d['files'] ?? null)) {
            return null;
        }
        $files = [];
        foreach ($d['files'] as $path => $sha) {
            $sha = array_values(array_filter(array_map('strtolower', array_map('strval', (array) $sha)), static fn (string $h): bool => preg_match('/^[a-f0-9]{64}$/', $h) === 1));
            if (is_string($path) && $sha !== [] && QuarantineEntry::safeKey($path)) {
                $files[$path] = $sha;
            }
        }

        return $files !== [] ? $files : null;
    }

    /** @param array<string, list<string>> $files */
    public static function encode(string $slug, string $version, array $files): string
    {
        return (string) json_encode(['theme' => $slug, 'version' => $version, 'files' => $files], JSON_UNESCAPED_SLASHES);
    }

    /**
     * The code files of a theme that is not on wordpress.org: each one is watched by its content.
     *
     * @param array<string, string> $actual path => SHA-256 on disk, of the code files
     * @param array<string, bool>   $danger path => dangerous calls found (PHP files)
     * @return array<string, array{fp: string, danger: bool}> «theme_file|<slug>/<path>» => «own:<48 hex>»
     */
    public static function own(string $slug, array $actual, array $danger = []): array
    {
        $items = [];
        foreach ($actual as $path => $sha) {
            if (!self::checked((string) $path)) {
                continue;
            }
            $items[Diff::THEME_FILE . '|' . $slug . '/' . $path] = ['fp' => self::OWN . substr(strtolower($sha), 0, 48), 'danger' => (bool) ($danger[$path] ?? false)];
        }

        return $items;
    }

    /** True for the fingerprint of a watched file of a theme that is not on wordpress.org. */
    public static function isOwn(string $fp): bool
    {
        return str_starts_with($fp, self::OWN);
    }
}
