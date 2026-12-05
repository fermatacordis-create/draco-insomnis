<?php

declare(strict_types=1);

namespace Tests\Unit;

use PHPUnit\Framework\TestCase;

/**
 * src/Defaults.php stores a default for each switch read on every visit. A stored value wins over the
 * default in the code, so both must say the same thing: every get_option() of one of those switches,
 * anywhere in src/, has to read it with the value Defaults saves.
 */
final class DefaultsTest extends TestCase
{
    /** @return array<string, string> option name => default, read from the file (it needs WordPress to load). */
    private static function values(): array
    {
        $src = (string) file_get_contents(dirname(__DIR__, 2) . '/src/Defaults.php');
        preg_match('/const VALUES = \[(.*?)\];/s', $src, $m);
        preg_match_all("/'(draco_[a-z_]+)' => '([^']*)'/", $m[1] ?? '', $pairs, PREG_SET_ORDER);
        $out = [];
        foreach ($pairs as $p) {
            $out[$p[1]] = $p[2];
        }

        return $out;
    }

    /** @return list<array{file: string, class: string, src: string}> */
    private static function sources(): array
    {
        $out = [];
        $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator(dirname(__DIR__, 2) . '/src'));
        foreach ($it as $file) {
            if ($file->getExtension() !== 'php') {
                continue;
            }
            $src = (string) file_get_contents($file->getPathname());
            preg_match('/^(?:final |abstract )?(?:class|trait|interface) (\w+)/m', $src, $c);
            $out[] = ['file' => $file->getPathname(), 'class' => $c[1] ?? '', 'src' => $src];
        }

        return $out;
    }

    public function test_every_reader_agrees_with_the_stored_default(): void
    {
        $values = self::values();
        $this->assertGreaterThan(20, count($values));
        $sources = self::sources();
        // ShortClassName::CONST => option name
        $consts = [];
        foreach ($sources as $s) {
            preg_match_all("/const (OPTION\\w*) = '(draco_[a-z_]+)'/", $s['src'], $m, PREG_SET_ORDER);
            foreach ($m as $c) {
                $consts[$s['class'] . '::' . $c[1]] = $c[2];
            }
        }
        $checked = 0;
        foreach ($sources as $s) {
            preg_match_all("/get_option\\(\\s*([\\\\\\w]+::OPTION\\w*|'draco_[a-z_]+')\\s*,\\s*'([^']*)'\\s*\\)/", $s['src'], $m, PREG_SET_ORDER);
            foreach ($m as $read) {
                $ref = $read[1];
                if ($ref[0] === "'") {
                    $name = trim($ref, "'");
                } else {
                    [$class, $const] = explode('::', $ref);
                    $class = $class === 'self' ? $s['class'] : substr((string) strrchr('\\' . $class, '\\'), 1);
                    $name = $consts[$class . '::' . $const] ?? '';
                }
                if (!isset($values[$name])) {
                    continue;
                }
                $checked++;
                $this->assertSame($values[$name], $read[2], basename($s['file']) . " reads {$name} with '{$read[2]}'");
            }
        }
        $this->assertGreaterThan(20, $checked);
    }

    public function test_uninstall_removes_every_stored_default(): void
    {
        $uninstall = (string) file_get_contents(dirname(__DIR__, 2) . '/uninstall.php');
        foreach (array_merge(array_keys(self::values()), ['draco_defaults_version']) as $name) {
            $this->assertStringContainsString("'{$name}'", $uninstall);
        }
    }
}
