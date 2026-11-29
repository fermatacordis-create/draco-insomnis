<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

/**
 * One file in Guardia's quarantine (docs/adr/0002), without WordPress: its names on disk, its record
 * and the checks a move needs.
 *
 * A quarantined file is kept as «<item>-<sha256>.quarantined», which no web server runs as PHP and no
 * Guardia scan lists, next to «<item>-<sha256>.json», its record: where it came from, its size,
 * permissions and hash, who moved it and when. The record carries the item's own hash too, because
 * «Empty Guardia» starts the item numbers again: a restore checks it against the item before using it.
 */
final class QuarantineEntry
{
    public const SUFFIX = '.quarantined';
    public const VERSION = 1;

    public static function base(int $itemId, string $sha256): string
    {
        return $itemId . '-' . $sha256;
    }

    /** The entry a stored file name belongs to, or null for anything else in the folder. */
    public static function parseName(string $name): ?array
    {
        if (preg_match('/^(\d+)-([0-9a-f]{64})(\.quarantined|\.json)$/', $name, $m) !== 1) {
            return null;
        }

        return ['item' => (int) $m[1], 'sha256' => $m[2], 'part' => $m[3] === self::SUFFIX ? 'file' : 'record'];
    }

    /**
     * A key from Guardia's table may become a path only if it cannot climb out of its folder.
     */
    public static function safeKey(string $key): bool
    {
        if ($key === '' || str_contains($key, "\0") || str_contains($key, '\\') || str_starts_with($key, '/') || preg_match('#^[a-z]:#i', $key) === 1) {
            return false;
        }
        foreach (explode('/', $key) as $part) {
            if ($part === '' || $part === '.' || $part === '..') {
                return false;
            }
        }

        return true;
    }

    /** True when $path (already resolved, no links) is inside $root and is not $root itself. */
    public static function inside(string $root, string $path): bool
    {
        $root = rtrim(str_replace('\\', '/', $root), '/') . '/';
        $path = str_replace('\\', '/', $path);

        return $root !== '/' && str_starts_with($path, $root) && strlen($path) > strlen($root);
    }

    /**
     * @param array{item: int, item_hash: string, kind: string, key: string, path: string, size: int, perms: int, sha256: string, at: string, by: int, where: string} $f
     */
    public static function record(array $f): string
    {
        return (string) json_encode(['v' => self::VERSION] + $f, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    }

    /**
     * @return array{item: int, item_hash: string, kind: string, key: string, path: string, size: int, perms: int, sha256: string, at: string, by: int, where: string}|null
     */
    public static function parseRecord(string $json): ?array
    {
        $r = json_decode($json, true);
        if (!is_array($r) || (int) ($r['v'] ?? 0) !== self::VERSION) {
            return null;
        }
        foreach (['item', 'size', 'perms', 'by'] as $k) {
            if (!isset($r[$k]) || !is_int($r[$k])) {
                return null;
            }
        }
        foreach (['item_hash', 'kind', 'key', 'path', 'sha256', 'at', 'where'] as $k) {
            if (!isset($r[$k]) || !is_string($r[$k])) {
                return null;
            }
        }
        if (preg_match('/^[0-9a-f]{64}$/', $r['sha256']) !== 1 || !self::safeKey($r['key'])) {
            return null;
        }
        unset($r['v']);

        /** @var array{item: int, item_hash: string, kind: string, key: string, path: string, size: int, perms: int, sha256: string, at: string, by: int, where: string} $r */
        return $r;
    }

    /** Permissions to give back on restore: the stored ones, never wider than 0755 and never executable-only. */
    public static function restorePerms(int $perms): int
    {
        $perms &= 0755;

        return ($perms & 0400) === 0 ? 0644 : $perms;
    }
}
