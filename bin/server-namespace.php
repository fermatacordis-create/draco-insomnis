<?php

declare(strict_types=1);

/*
 * Gives the shared engines of a built server edition a namespace of their own:
 * DracoInsomnis\Core\… becomes DracoInsomnis\Server\Core\… in every PHP file of the folder.
 *
 * The server edition loads before every PHP script (auto_prepend_file). With the plain namespace, a
 * WordPress plugin, Laravel package or other CMS module of Draco of another version on the same server
 * found the guard's copies already loaded and broke ("contains 1 abstract method" or "cannot declare").
 * With its own namespace both run, each with its own engines.
 *
 *   php bin/server-namespace.php <share folder>
 */

$dir = $argv[1] ?? '';
if ($dir === '' || !is_dir($dir)) {
    fwrite(STDERR, "usage: php bin/server-namespace.php <share folder>\n");
    exit(2);
}

$files = [];
$it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS));
foreach ($it as $f) {
    if ($f->isFile() && ($f->getExtension() === 'php' || $f->getFilename() === 'draco')) {
        $files[] = $f->getPathname();
    }
}

$changed = 0;
foreach ($files as $path) {
    $src = (string) file_get_contents($path);
    // DracoInsomnis\Core, DracoInsomnis\\Core (inside strings) — never DracoInsomnis\CoreSomething.
    $out = (string) preg_replace('/DracoInsomnis(\\\\+)Core(?![A-Za-z0-9_])/', 'DracoInsomnis$1Server$1Core', $src);
    if ($out !== $src) {
        file_put_contents($path, $out);
        $changed++;
    }
}

// Nothing may still name the shared namespace.
foreach ($files as $path) {
    if (preg_match('/DracoInsomnis\\\\+Core(?![A-Za-z0-9_])/', (string) file_get_contents($path)) === 1) {
        fwrite(STDERR, "still DracoInsomnis\\Core in $path\n");
        exit(1);
    }
}

echo "server namespace: $changed of " . count($files) . " files\n";
