<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

defined('ABSPATH') || exit;

/**
 * Themes that are not on wordpress.org and that an administrator said are theirs (docs/adr/0012).
 *
 * Trusting a theme records who did it, when and at which version, and marks its watched files as
 * expected, one record entry each, as their own buttons do. It does not stop the watching: a change
 * without a new version is still a finding, and an updated theme takes its new files as its baseline
 * (docs/adr/0011) and keeps its trust.
 */
final class TrustedThemes
{
    public const OPTION = 'draco_guardia_trusted_themes';

    /** @return array<string, array{version: string, by: int, at: int}> slug => who, when, which version */
    public static function all(): array
    {
        $out = [];
        foreach ((array) get_option(self::OPTION, []) as $slug => $t) {
            if (is_string($slug) && self::validSlug($slug) && is_array($t)) {
                $out[$slug] = ['version' => (string) ($t['version'] ?? ''), 'by' => (int) ($t['by'] ?? 0), 'at' => (int) ($t['at'] ?? 0)];
            }
        }

        return $out;
    }

    public static function is(string $slug): bool
    {
        return isset(self::all()[$slug]);
    }

    /**
     * Trusts a theme the last scan found not to be on wordpress.org.
     *
     * @return int|null how many of its files were marked as expected; null when it cannot be trusted
     */
    public static function trust(string $slug, int $userId): ?int
    {
        $last = Scanner::last();
        if (!self::validSlug($slug) || $last === null || !in_array($slug, array_map('strval', (array) ($last['unchecked_themes'] ?? [])), true)) {
            return null;
        }
        $all = self::all();
        $all[$slug] = ['version' => (string) wp_get_theme($slug)->get('Version'), 'by' => $userId, 'at' => time()];
        update_option(self::OPTION, $all, false);
        $done = 0;
        foreach (Store::openUnder(Diff::THEME_FILE, $slug . '/') as $id) {
            $done += Store::remediate($id, Remediation::ACCEPT, $userId, 'ok', ['why' => 'trusted_theme']) ? 1 : 0;
        }

        return $done;
    }

    public static function untrust(string $slug): bool
    {
        $all = self::all();
        if (!isset($all[$slug])) {
            return false;
        }
        unset($all[$slug]);
        update_option(self::OPTION, $all, false);

        return true;
    }

    /**
     * After a scan: a trusted theme that was updated keeps its trust at the new version.
     *
     * @param array<string, string> $versions slug => installed version, of the themes not on wordpress.org
     */
    public static function follow(array $versions): void
    {
        $all = self::all();
        $changed = false;
        foreach ($all as $slug => $t) {
            if (isset($versions[$slug]) && $versions[$slug] !== $t['version']) {
                $all[$slug]['version'] = $versions[$slug];
                $changed = true;
            }
        }
        if ($changed) {
            update_option(self::OPTION, $all, false);
        }
    }

    public static function validSlug(string $slug): bool
    {
        return preg_match('/^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/', $slug) === 1;
    }
}
