<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

/**
 * One SHA-256 for the code of a whole plugin or theme (docs/adr/0024), without WordPress: the same files
 * give the same digest wherever they are, and one changed, new or missing code file gives another.
 *
 * Only code counts (PHP, JavaScript, HTML templates, .htaccess), the same files Vigía watches in themes.
 * A linked folder is not followed: where it points to is part of the digest instead.
 */
final class Digest
{
    /**
     * @param string $path     a folder, or the file of a single-file plugin
     * @param float  $deadline microtime(true) to stop at
     * @return array{digest: string, files: int, complete: bool}|null null: out of time;
     *     complete false: something could not be read, so the digest proves nothing
     */
    public static function of(string $path, float $deadline): ?array
    {
        if (is_file($path)) {
            $sha = @hash_file('sha256', $path); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- a file that cannot be read is told by the result

            return ['digest' => self::sum([basename($path) => (string) $sha]), 'files' => 1, 'complete' => $sha !== false];
        }
        $sums = [];
        $complete = true;
        $folders = [''];
        while ($folders !== []) {
            $rel = (string) array_pop($folders);
            $names = @scandir(rtrim($path . '/' . $rel, '/')); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- as above
            if ($names === false) {
                $complete = false;
                continue;
            }
            foreach ($names as $name) {
                if ($name === '.' || $name === '..') {
                    continue;
                }
                if (microtime(true) > $deadline) {
                    return null;
                }
                $key = $rel === '' ? $name : $rel . '/' . $name;
                $full = $path . '/' . $key;
                if (is_link($full) && is_dir($full)) {
                    $sums[$key] = 'link:' . (string) readlink($full);
                } elseif (is_dir($full)) {
                    $folders[] = $key;
                } elseif (ThemeFiles::checked($key)) {
                    $sha = @hash_file('sha256', $full); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- as above
                    $complete = $complete && $sha !== false;
                    $sums[$key] = (string) $sha;
                }
            }
        }

        return ['digest' => self::sum($sums), 'files' => count($sums), 'complete' => $complete];
    }

    /** @param array<int|string, string> $sums path => SHA-256, in any order */
    public static function sum(array $sums): string
    {
        ksort($sums, SORT_STRING);
        $lines = '';
        foreach ($sums as $path => $sha) {
            $lines .= $path . "\0" . $sha . "\n";
        }

        return hash('sha256', $lines);
    }
}
