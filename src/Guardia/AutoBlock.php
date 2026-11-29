<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

defined('ABSPATH') || exit;

/**
 * Automatic block (docs/adr/0002): off until an administrator switches it on. After each scan, a PHP
 * file in uploads that just appeared, or came back, and matches the web-shell rule (WebShell) is
 * blocked the same way an administrator would block it, checked by a request. Nothing is moved,
 * quarantined or deleted by itself.
 */
final class AutoBlock
{
    public const OPTION = 'draco_guardia_autoblock';
    private const SNIFF = 262144;

    public static function enabled(): bool
    {
        return get_option(self::OPTION, 'no') === 'yes';
    }

    /**
     * @param list<array{id: string, event: string}> $events
     * @return list<string> what was blocked, as «kind|key»
     */
    public static function run(array $events): array
    {
        if (!self::enabled()) {
            return [];
        }
        $out = [];
        foreach ($events as $e) {
            if (!in_array($e['event'], [Diff::NEW, Diff::BACK], true) || Diff::kindOf($e['id']) !== Diff::UPLOAD_PHP) {
                continue;
            }
            $key = Diff::keyOf($e['id']);
            $path = Quarantine::source(Diff::UPLOAD_PHP, $key);
            if ($path === '') {
                continue;
            }
            $head = @file_get_contents($path, false, null, 0, self::SNIFF); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- a local file, read only
            if (!is_string($head) || !WebShell::matches($key, $head)) {
                continue;
            }
            $itemId = Store::idOf($e['id']);
            if ($itemId > 0 && Block::add($itemId, 0) === Block::OK) {
                $out[] = $e['id'];
            }
        }

        return $out;
    }
}
