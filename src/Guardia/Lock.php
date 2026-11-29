<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

defined('ABSPATH') || exit;

/** One administrator at a time per Guardia item (docs/adr/0002): an option only one request can add. */
final class Lock
{
    private const PREFIX = 'draco_guardia_lock_';
    private const SECONDS = 60;

    public static function take(int $itemId): bool
    {
        $key = self::PREFIX . $itemId;
        if (add_option($key, (string) (time() + self::SECONDS), '', false)) {
            return true;
        }
        if ((int) get_option($key, 0) < time()) {
            delete_option($key);

            return add_option($key, (string) (time() + self::SECONDS), '', false);
        }

        return false;
    }

    public static function release(int $itemId): void
    {
        delete_option(self::PREFIX . $itemId);
    }
}
