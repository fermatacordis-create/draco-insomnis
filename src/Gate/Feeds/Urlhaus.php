<?php

declare(strict_types=1);

namespace DracoInsomnis\Gate\Feeds;

use DracoInsomnis\Plugin;

defined('ABSPATH') || exit;

/**
 * URLhaus (abuse.ch), malware links. Standalone plugin only, never when Draco is bundled in another
 * product: free use is non-profit; commercial use needs a Spamhaus subscription (abuse.ch terms of use,
 * sections 3 and 4). The owner's own key, and the owner confirms the use before switching it on.
 */
final class Urlhaus extends LinkFeed
{
    public const ID = 'urlhaus';
    public const OPTION_ENABLED = 'draco_urlhaus_enabled';
    public const OPTION_CONFIRMED = 'draco_urlhaus_confirmed';
    public const OPTION_STATE = 'draco_urlhaus_state';
    public const KEY_CONSTANT = 'DRACO_URLHAUS_KEY';
    /** The export file; the documented one by default. Another can be set with DRACO_URLHAUS_EXPORT. */
    public const DEFAULT_EXPORT = 'recent.csv';
    private const BASE = 'https://urlhaus-api.abuse.ch/v2/files/exports/';

    public function id(): string
    {
        return self::ID;
    }

    public function name(): string
    {
        return 'URLhaus';
    }

    public function enabledOption(): string
    {
        return self::OPTION_ENABLED;
    }

    public function stateOption(): string
    {
        return self::OPTION_STATE;
    }

    public function allowedHere(): bool
    {
        return !Plugin::bundled();
    }

    public function hasKey(): bool
    {
        return self::key() !== '';
    }

    public function active(): bool
    {
        return parent::active() && $this->hasKey() && get_option(self::OPTION_CONFIRMED, 'no') === 'yes';
    }

    private static function key(): string
    {
        $key = defined(self::KEY_CONSTANT) ? (string) constant(self::KEY_CONSTANT) : '';

        return preg_match('/^[A-Za-z0-9_-]{16,128}$/', $key) === 1 ? $key : '';
    }

    public function download(): array
    {
        if (!$this->allowedHere() || !$this->hasKey()) {
            return ['', 'no key'];
        }
        $export = defined('DRACO_URLHAUS_EXPORT') && preg_match('/^[a-z0-9_.-]{3,40}$/', (string) constant('DRACO_URLHAUS_EXPORT')) === 1
            ? (string) constant('DRACO_URLHAUS_EXPORT') : self::DEFAULT_EXPORT;

        return $this->get(self::BASE . rawurlencode(self::key()) . '/' . $export, 'Draco-Insomnis', [401 => 'key refused (HTTP 401)', 403 => 'key refused (HTTP 403)']);
    }
}
