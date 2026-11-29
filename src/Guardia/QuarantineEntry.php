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

    /**
     * The manifest of the copy an administrator downloads before deleting a quarantined file
     * (docs/adr/0002): where the file came from and the SHA-256 of everything in the ZIP.
     *
     * @param array{kind: string, key: string, path: string, size: int, perms: int, sha256: string, at: string, by: int} $rec
     * @param array<string, string> $contents ZIP path => content
     * @param array{draco: string, wordpress: string} $versions
     * @return array<string, mixed>
     */
    public static function manifest(array $rec, array $contents, array $versions, string $now): array
    {
        $files = [];
        foreach ($contents as $path => $content) {
            $files[$path] = hash('sha256', $content);
        }
        ksort($files);

        return [
            'package' => self::VERSION,
            'created' => $now,
            'draco' => $versions['draco'],
            'wordpress' => $versions['wordpress'],
            'item' => ['kind' => $rec['kind'], 'key' => $rec['key'], 'path' => $rec['path'], 'size' => $rec['size'], 'perms' => sprintf('%04o', $rec['perms']), 'sha256' => $rec['sha256']],
            'quarantined' => ['at' => $rec['at'], 'by' => $rec['by']],
            'files' => $files,
        ];
    }

    /**
     * Whether a package's files are the ones its manifest lists, unchanged.
     *
     * @param array<string, mixed>  $manifest
     * @param array<string, string> $contents ZIP path => content, the manifest itself left out
     */
    public static function intact(array $manifest, array $contents): bool
    {
        $listed = is_array($manifest['files'] ?? null) ? $manifest['files'] : [];
        if ($listed === [] || count($listed) !== count($contents)) {
            return false;
        }
        foreach ($contents as $path => $content) {
            if (!isset($listed[$path]) || !hash_equals((string) $listed[$path], hash('sha256', $content))) {
                return false;
            }
        }
        $item = is_array($manifest['item'] ?? null) ? $manifest['item'] : [];
        $file = 'files/' . (string) ($item['key'] ?? '');

        return isset($contents[$file]) && hash_equals((string) ($item['sha256'] ?? ''), hash('sha256', $contents[$file]));
    }

    /** Permissions to give back on restore: the stored ones, never wider than 0755 and never executable-only. */
    public static function restorePerms(int $perms): int
    {
        $perms &= 0755;

        return ($perms & 0400) === 0 ? 0644 : $perms;
    }
}
