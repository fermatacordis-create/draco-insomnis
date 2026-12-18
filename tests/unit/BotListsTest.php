<?php

declare(strict_types=1);

namespace Tests\Unit;

use DracoInsomnis\Core\BotLists;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

foreach (['NetList', 'BotLists'] as $draco_class) {
    require_once dirname(__DIR__, 2) . '/src/Core/' . $draco_class . '.php';
}

/**
 * Crawlers checked against their companies' address lists (docs/adr/0021). Calling a real crawler fake
 * would lock it out of the site, so the "not sure" cases matter as much as the fake ones.
 */
final class BotListsTest extends TestCase
{
    private const NOW = 1_800_000_000;
    private const CLAUDE = 'Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)';

    /** @return array<string, array{string, string}> */
    public static function agents(): array
    {
        return [
            'claudebot' => [self::CLAUDE, 'anthropic'],
            'claude-user' => ['Mozilla/5.0 (compatible; Claude-User/1.0; +Claude-User@anthropic.com)', 'anthropic'],
            'claude-searchbot' => ['Mozilla/5.0 (compatible; Claude-SearchBot/1.0)', 'anthropic'],
            'gptbot' => ['Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; GPTBot/1.2; +https://openai.com/gptbot', 'openai_gptbot'],
            'oai-searchbot' => ['Mozilla/5.0 (compatible; OAI-SearchBot/1.0; +https://openai.com/searchbot)', 'openai_search'],
            'chatgpt-user' => ['Mozilla/5.0 (compatible; ChatGPT-User/1.0; +https://openai.com/bot)', 'openai_user'],
            'perplexitybot' => ['Mozilla/5.0 (compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)', 'perplexity_bot'],
            'perplexity-user' => ['Mozilla/5.0 (compatible; Perplexity-User/1.0; +https://perplexity.ai/perplexity-user)', 'perplexity_user'],
            'googlebot' => ['Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)', 'google'],
            'googleother' => ['GoogleOther', 'google'],
            'bingbot' => ['Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)', 'bing'],
            'applebot' => ['Mozilla/5.0 (Applebot/0.1; +http://www.apple.com/go/applebot)', 'apple'],
            'browser' => ['Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36', ''],
            'curl' => ['curl/8.5.0', ''],
            'empty' => ['', ''],
        ];
    }

    #[DataProvider('agents')]
    public function test_who_a_user_agent_claims_to_be(string $ua, string $id): void
    {
        $this->assertSame($id, BotLists::claimed($ua));
    }

    public function test_a_published_file_is_read_and_bad_ranges_are_dropped(): void
    {
        $json = json_encode(['creationTime' => '2026-12-08T00:00:00Z', 'prefixes' => [
            ['ipv4Prefix' => '216.73.216.0/22'],
            ['ipv6Prefix' => '2607:6BC0::/48'],
            ['ipv4Prefix' => '0.0.0.0/0'],        // the whole internet: never
            ['ipv4Prefix' => '10.0.0.0/7'],       // wider than /8
            ['ipv6Prefix' => '2000::/3'],         // wider than /16
            ['ipv4Prefix' => '300.1.1.0/24'],     // not an address
            ['ipv4Prefix' => '192.0.2.1'],        // no prefix length
            ['ipv4Prefix' => '192.0.2.0/33'],
            'junk',
            ['ipv4Prefix' => '216.73.216.0/22'],  // repeated
        ]]);
        $this->assertSame(['216.73.216.0/22', '2607:6bc0::/48'], BotLists::parse((string) $json));
    }

    public function test_something_that_is_not_such_a_file_is_refused(): void
    {
        foreach (['', 'null', '<html>Just a moment...</html>', '{"creationTime":"x"}', '{"prefixes":"x"}'] as $text) {
            $this->assertNull(BotLists::parse($text), $text);
        }
    }

    /** @return array<string, array{at: int, nets: list<string>}> */
    private static function lists(int $at = self::NOW - 3600): array
    {
        return ['anthropic' => ['at' => $at, 'nets' => ['216.73.216.0/22', '2607:6bc0::/48']]];
    }

    public function test_the_real_crawler_is_verified_and_an_impostor_is_fake(): void
    {
        $this->assertSame('verified', BotLists::verdict(self::CLAUDE, '216.73.217.40', self::lists(), self::NOW));
        $this->assertSame('verified', BotLists::verdict(self::CLAUDE, '2607:6bc0::10', self::lists(), self::NOW));
        $this->assertSame('fake', BotLists::verdict(self::CLAUDE, '203.0.113.7', self::lists(), self::NOW));
        $this->assertSame('fake', BotLists::verdict(self::CLAUDE, '2001:db8::1', self::lists(), self::NOW));
    }

    public function test_a_person_is_never_judged(): void
    {
        $this->assertSame('none', BotLists::verdict('Mozilla/5.0 (Windows NT 10.0) Chrome/131.0', '203.0.113.7', self::lists(), self::NOW));
    }

    public function test_without_a_fresh_list_nobody_is_called_fake(): void
    {
        $this->assertSame('unknown', BotLists::verdict(self::CLAUDE, '203.0.113.7', [], self::NOW), 'never downloaded');
        $this->assertSame('unknown', BotLists::verdict(self::CLAUDE, '203.0.113.7', self::lists(self::NOW - BotLists::STALE_AFTER - 1), self::NOW), 'stale');
        $this->assertSame('unknown', BotLists::verdict(self::CLAUDE, '203.0.113.7', ['anthropic' => ['at' => self::NOW, 'nets' => []]], self::NOW), 'empty');
        $this->assertSame('unknown', BotLists::verdict(self::CLAUDE, 'not-an-ip', self::lists(), self::NOW), 'no address');
        // Another company's list does not count for this one.
        $this->assertSame('unknown', BotLists::verdict('GPTBot/1.2', '203.0.113.7', self::lists(), self::NOW));
    }

    public function test_the_day_counter_samples_the_log_and_cleans_up(): void
    {
        $dir = sys_get_temp_dir() . '/draco-bots-' . getmypid() . '-' . mt_rand();
        mkdir($dir);
        try {
            $samples = 0;
            for ($i = 1; $i <= 250; $i++) {
                $seen = BotLists::countFake($dir, self::NOW);
                $this->assertSame($i, $seen['count']);
                $samples += $seen['sample'] ? 1 : 0;
            }
            $this->assertSame(22, $samples, 'the first 20, then the 100th and the 200th');
            BotLists::countFake($dir, self::NOW - 40 * 86400);
            $this->assertSame([gmdate('Y-m-d', self::NOW) => 250, gmdate('Y-m-d', self::NOW - 40 * 86400) => 1], BotLists::daily($dir));
            BotLists::cleanup($dir, self::NOW);
            $this->assertSame([gmdate('Y-m-d', self::NOW) => 250], BotLists::daily($dir));
        } finally {
            array_map('unlink', (array) glob($dir . '/*'));
            rmdir($dir);
        }
    }

    public function test_every_source_is_https_and_has_agents(): void
    {
        foreach (BotLists::SOURCES as $id => $source) {
            $this->assertNotSame([], $source['urls'], $id);
            $this->assertNotSame([], $source['agents'], $id);
            foreach ($source['urls'] as $url) {
                $this->assertStringStartsWith('https://', $url, $id);
            }
            foreach ($source['agents'] as $token) {
                $this->assertSame(strtolower($token), $token, $id);
            }
        }
    }
}
