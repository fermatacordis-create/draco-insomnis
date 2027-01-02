<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

/**
 * Plugin files against the official checksums from wordpress.org (docs/adr/0004), without WordPress.
 *
 * downloads.wordpress.org/plugin-checksums/<slug>/<version>.json lists every file of a release with its
 * SHA-256 and gives «source», the folder of that release in plugins.svn.wordpress.org. Two findings: a
 * file of the release whose content differs («modified», only code: PHP, JavaScript, .htaccess), and a
 * PHP file inside the plugin's folder that the release does not have («extra»).
 */
final class PluginFiles
{
    public const API = 'https://downloads.wordpress.org/plugin-checksums/';
    /**
     * Plugins that are not on wordpress.org and publish the same list themselves (docs/adr/0025): slug =>
     * where the list of each version is. Fixed here, never a setting of the site, so whoever gets into
     * a site cannot point Draco at a list of their own. The answer has the shape of wordpress.org's.
     */
    public const OWN = [
        'optimizador-pro-notoriusvision' => 'https://downloads.notoriusvision.com/opnv/wp-swnv/checksums/',
    ];
    private const SVN = 'https://plugins.svn.wordpress.org/';
    /** Files whose changes matter: what a server or a browser runs. */
    private const CODE = '/(\.(php\d?|phtml|phar|pht|js)|(^|\/)\.htaccess)$/i';
    private const PHP = '/\.(php\d?|phtml|phar|pht)$/i';

    /** A plugin's slug on wordpress.org from its main file («akismet/akismet.php» → «akismet»); '' for a single-file plugin. */
    public static function slugOf(string $pluginFile): string
    {
        $slug = (string) strstr($pluginFile, '/', true);

        return preg_match('/^[a-z0-9][a-z0-9._-]{0,99}$/', $slug) === 1 ? $slug : '';
    }

    /** Where the checksums of one release are, or '' for anything that is not a plain slug and version. */
    public static function sumsUrl(string $slug, string $version): string
    {
        if (preg_match('/^[a-z0-9][a-z0-9._-]{0,99}$/', $slug) !== 1 || preg_match('/^[0-9A-Za-z][0-9A-Za-z.+_-]{0,39}$/', $version) !== 1) {
            return '';
        }

        return isset(self::OWN[$slug]) ? self::OWN[$slug] . $version . '.json' : self::API . $slug . '/' . $version . '.json';
    }

    /** A plugin that publishes its own official list (docs/adr/0025). */
    public static function isOwn(string $slug): bool
    {
        return isset(self::OWN[$slug]);
    }

    /**
     * The checksums answer, reduced to what Guardia uses; null when it is not one for this plugin.
     *
     * «source» is one folder, or a list when the same files were published in several releases
     * (hello-dolly 1.7.2 answers with the folders of 1.7.2 and 1.7.3): the one of this version comes first.
     *
     * @return array{source: string, sources: list<string>, files: array<string, list<string>>}|null path => accepted SHA-256 values
     */
    public static function parse(string $json, string $slug): ?array
    {
        $d = json_decode($json, true);
        if (!is_array($d) || ($d['plugin'] ?? '') !== $slug || !is_array($d['files'] ?? null)) {
            return null;
        }
        $files = [];
        foreach ($d['files'] as $path => $sums) {
            if (!is_string($path) || !is_array($sums) || !QuarantineEntry::safeKey($path)) {
                continue;
            }
            // A file may carry several values when releases were re-packed: any of them is official.
            $sha = array_values(array_filter(array_map('strtolower', array_map('strval', (array) ($sums['sha256'] ?? []))), static fn (string $h): bool => preg_match('/^[a-f0-9]{64}$/', $h) === 1));
            if ($sha !== []) {
                $files[$path] = $sha;
            }
        }
        $sources = [];
        foreach ((array) ($d['source'] ?? []) as $src) {
            if (is_string($src) && str_starts_with($src, self::SVN . $slug . '/')) {
                $sources[] = rtrim($src, '/') . '/';
            }
        }
        // A plugin with its own list publishes no files one by one: Draco can compare it, not put a file back.
        if ($files === [] || ($sources === [] && !self::isOwn($slug))) {
            return null;
        }
        if ($sources === []) {
            return ['source' => '', 'sources' => [], 'files' => $files];
        }
        $own = self::SVN . $slug . '/tags/' . (string) ($d['version'] ?? '') . '/';
        usort($sources, static fn (string $a, string $b): int => ($b === $own) <=> ($a === $own));

        return ['source' => $sources[0], 'sources' => $sources, 'files' => $files];
    }

    /** True for the files whose changes Guardia reports. */
    public static function checked(string $path): bool
    {
        return preg_match(self::CODE, $path) === 1;
    }

    public static function isPhp(string $path): bool
    {
        return preg_match(self::PHP, $path) === 1;
    }

    /**
     * Pure comparison of one plugin.
     *
     * @param array<string, list<string>> $files   path => official SHA-256 values (from parse())
     * @param array<string, string>       $actual  path => SHA-256 on disk, for the checked files of $files that exist
     * @param list<string>                $php     every PHP file in the plugin's folder, relative to it
     * @param array<string, bool>         $danger  path => dangerous calls found, for the extra PHP files
     * @param string                      $kind    Diff::PLUGIN_FILE, or Diff::THEME_FILE for a theme (docs/adr/0011)
     * @return array<string, array{fp: string, danger: bool}> «plugin_file|<slug>/<path>» => «modified:<48 hex of sha256>» or «extra»
     */
    public static function deviations(string $slug, array $files, array $actual, array $php, array $danger = [], string $kind = Diff::PLUGIN_FILE): array
    {
        $items = [];
        foreach ($files as $path => $sha) {
            $code = $kind === Diff::THEME_FILE ? ThemeFiles::checked($path) : self::checked($path);
            if (!$code || !isset($actual[$path]) || in_array(strtolower($actual[$path]), $sha, true)) {
                continue;
            }
            $items[$kind . '|' . $slug . '/' . $path] = ['fp' => self::modified($actual[$path]), 'danger' => true];
        }
        foreach ($php as $path) {
            if (isset($files[$path]) || !self::isPhp($path)) {
                continue;
            }
            $items[$kind . '|' . $slug . '/' . $path] = ['fp' => 'extra', 'danger' => (bool) ($danger[$path] ?? false)];
        }

        return $items;
    }

    /** The fingerprint of a modified file: it has to fit Guardia's 64-character column, so 48 hex digits of its SHA-256. */
    public static function modified(string $sha256): string
    {
        return 'modified:' . substr(strtolower($sha256), 0, 48);
    }

    /** Where the official copy of one file is, or '' when the path could lead anywhere else. */
    public static function officialUrl(string $source, string $path): string
    {
        if (!str_starts_with($source, self::SVN) || !QuarantineEntry::safeKey($path) || preg_match('#^[A-Za-z0-9._/@+-]+$#', $path) !== 1) {
            return '';
        }

        return rtrim($source, '/') . '/' . implode('/', array_map('rawurlencode', explode('/', $path)));
    }
}
