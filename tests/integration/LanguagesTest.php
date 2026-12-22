<?php

declare(strict_types=1);

namespace Tests\Integration;

/** A language pack from WordPress.org wins; the plugin's own translation fills what it lacks. */
final class LanguagesTest extends TestCase
{
    private const DOMAIN = 'draco-insomnis';
    private const PLURAL = ['%d change is yours now. The history keeps that it was not confirmed at first.', '%d changes are yours now. The history keeps that they were not confirmed at first.'];

    private string $pack = '';
    private string $kept = '';

    protected function setUp(): void
    {
        parent::setUp();
        $dir = WP_LANG_DIR . '/plugins';
        wp_mkdir_p($dir);
        $this->pack = $dir . '/draco-insomnis-nl_NL.l10n.php';
        $this->kept = is_file($this->pack) ? (string) file_get_contents($this->pack) : '';
        add_filter('locale', [$this, 'dutch']);
    }

    protected function tearDown(): void
    {
        remove_filter('locale', [$this, 'dutch']);
        $this->kept !== '' ? file_put_contents($this->pack, $this->kept) : (is_file($this->pack) && unlink($this->pack));
        $this->forget();
        parent::tearDown();
    }

    public function dutch(): string
    {
        return 'nl_NL';
    }

    /** As switch_to_locale() does with each plugin; and the files it read, so that they are looked for again. */
    private static function unload(): void
    {
        unload_textdomain(self::DOMAIN, true);
        \WP_Translation_Controller::get_instance()->unload_textdomain(self::DOMAIN);
    }

    private function forget(): void
    {
        self::unload();
        $GLOBALS['wp_textdomain_registry'] = new \WP_Textdomain_Registry();
        $GLOBALS['wp_textdomain_registry']->init();
        \DracoInsomnis\Languages::path();
    }

    /** @param array<string, string>|null $messages what the pack has; null: there is no pack */
    private function pack(?array $messages): void
    {
        if ($messages === null) {
            is_file($this->pack) && unlink($this->pack);
        } else {
            file_put_contents($this->pack, '<?php return ' . var_export(['domain' => self::DOMAIN, 'plural-forms' => 'nplurals=2; plural=n != 1;', 'language' => 'nl_NL', 'messages' => $messages], true) . ';');
            function_exists('opcache_invalidate') && opcache_invalidate($this->pack, true);
        }
        $this->forget();
    }

    private static function t(string $text): string
    {
        return translate($text, self::DOMAIN); // phpcs:ignore WordPress.WP.I18n
    }

    public function test_the_pack_wins_and_the_plugin_fills_the_rest(): void
    {
        $this->pack(['Origin' => 'Uit het pakket']);
        $this->assertSame('Uit het pakket', self::t('Origin'), 'the community translation wins');
        $this->assertSame('Ik was het', self::t('It was me'), 'the pack lacks it: the plugin has it');
        $this->assertSame('No such text', self::t('No such text'));
        foreach ([1 => 'wijziging staat', 3 => 'wijzigingen staan'] as $n => $has) {
            $this->assertStringContainsString($has, translate_nooped_plural(['singular' => self::PLURAL[0], 'plural' => self::PLURAL[1], 'context' => null, 'domain' => self::DOMAIN], $n));
        }
    }

    public function test_both_survive_a_change_of_language(): void
    {
        $this->pack(['Origin' => 'Uit het pakket']);
        $this->assertSame('Uit het pakket', self::t('Origin'));
        self::unload();
        $this->assertSame('Uit het pakket', self::t('Origin'), 'the pack is still found');
        $this->assertSame('Ik was het', self::t('It was me'));
    }

    public function test_without_a_pack_the_plugin_is_enough(): void
    {
        $this->pack(null);
        $this->assertSame('Herkomst', self::t('Origin'));
        $this->assertSame('Ik was het', self::t('It was me'));
    }

    public function test_the_plugin_never_asks_for_load_plugin_textdomain(): void
    {
        $main = (string) file_get_contents(DRACO_INSOMNIS_FILE);
        $this->assertStringNotContainsString('load_plugin_textdomain(', $main, 'discouraged on WordPress.org: Languages::path() does its part');
        $this->assertSame(0, has_action('plugins_loaded', [\DracoInsomnis\Languages::class, 'register']));
    }

    public function test_another_plugin_is_left_alone(): void
    {
        $this->assertFalse(\DracoInsomnis\Languages::load(false, 'another-plugin', WP_LANG_DIR . '/plugins/another-plugin-nl_NL.mo', 'nl_NL'));
        $this->assertTrue(\DracoInsomnis\Languages::load(true, self::DOMAIN, 'x.mo', 'nl_NL'), 'somebody already did it');
        $this->assertFalse(\DracoInsomnis\Languages::load(false, self::DOMAIN, WP_LANG_DIR . '/plugins/draco-insomnis-eo.mo', 'eo'), 'a language the plugin does not have');
    }
}
