<?php

declare(strict_types=1);

namespace DracoInsomnis\Gate\Feeds;

defined('ABSPATH') || exit;

/**
 * TweetFeed (docs/adr/0007): links that about 95 security researchers posted on X in the last 30 days
 * (phishing, malware, ClickFix), gathered every 15 minutes. Public domain (CC0 1.0): allowed everywhere,
 * commercial use included, no key. Nobody checks the entries before they are listed, so it is not
 * verified: a hit holds a comment for moderation and adds a warning to a contact message.
 */
final class Tweetfeed extends LinkFeed
{
    public const ID = 'tweetfeed';
    public const OPTION_ENABLED = 'draco_tweetfeed_enabled';
    public const OPTION_STATE = 'draco_tweetfeed_state';
    public const TERMS = 'https://tweetfeed.live/tos/';
    private const URL = 'https://api.tweetfeed.live/v1/blocklist/urls.txt';

    public function id(): string
    {
        return self::ID;
    }

    public function name(): string
    {
        return 'TweetFeed';
    }

    public function enabledOption(): string
    {
        return self::OPTION_ENABLED;
    }

    public function stateOption(): string
    {
        return self::OPTION_STATE;
    }

    public function verified(): bool
    {
        return false;
    }

    /** Most entries are the front page of a site made for the attack. */
    public function rootIsHost(): bool
    {
        return true;
    }

    public function download(): array
    {
        return $this->get(self::URL, 'Draco-Insomnis (WordPress plugin)');
    }
}
