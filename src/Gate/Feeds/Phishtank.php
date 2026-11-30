<?php

declare(strict_types=1);

namespace DracoInsomnis\Gate\Feeds;

defined('ABSPATH') || exit;

/**
 * PhishTank (Cisco Talos), verified phishing still online: everywhere. Its FAQ allows commercial and
 * non-commercial use; a free key from the owner's account is optional (without one, a few downloads a day).
 */
final class Phishtank extends LinkFeed
{
    public const ID = 'phishtank';
    public const OPTION_ENABLED = 'draco_phishtank_enabled';
    public const OPTION_STATE = 'draco_phishtank_state';
    public const KEY_CONSTANT = 'DRACO_PHISHTANK_KEY';
    public const TERMS = 'https://phishtank.org/faq.php';
    private const BASE = 'https://data.phishtank.com/data/';

    public function id(): string
    {
        return self::ID;
    }

    public function name(): string
    {
        return 'PhishTank';
    }

    public function enabledOption(): string
    {
        return self::OPTION_ENABLED;
    }

    public function stateOption(): string
    {
        return self::OPTION_STATE;
    }

    public function rootIsHost(): bool
    {
        return true;
    }

    /** The key is optional: this says whether one is set. */
    public function hasKey(): bool
    {
        return self::key() !== '';
    }

    private static function key(): string
    {
        $key = defined(self::KEY_CONSTANT) ? (string) constant(self::KEY_CONSTANT) : '';

        return preg_match('/^[A-Za-z0-9]{16,128}$/', $key) === 1 ? $key : '';
    }

    public function download(): array
    {
        $key = self::key();
        // PhishTank asks for a descriptive user agent that starts with «phishtank/».
        return $this->get(self::BASE . ($key !== '' ? rawurlencode($key) . '/' : '') . 'online-valid.csv.gz', 'phishtank/draco-insomnis', [
            509 => 'too many downloads today (HTTP 509): a free PhishTank key lifts the limit',
        ]);
    }
}
