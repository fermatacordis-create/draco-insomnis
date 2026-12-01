<?php
declare(strict_types=1);

namespace Tests\Unit;

use DracoInsomnis\Guardia\Diff;
use DracoInsomnis\Guardia\PluginFiles;
use DracoInsomnis\Guardia\ThemeFiles as T;
use PHPUnit\Framework\TestCase;

/** Theme files (docs/adr/0011): the release ZIP as checksums, and themes not on wordpress.org. */
final class GuardiaThemeFilesTest extends TestCase
{
    private const A = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
    private const B = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';

    public function test_zip_address(): void
    {
        $this->assertSame('https://downloads.wordpress.org/theme/twentytwentyfive.1.3.zip', T::zipUrl('twentytwentyfive', '1.3'));
        $this->assertSame('', T::zipUrl('../evil', '1.0'));
        $this->assertSame('', T::zipUrl('astra', '1.0/../../x'));
    }

    public function test_release_zip_as_checksums(): void
    {
        $entries = ['astra/' => self::A, 'astra/header.php' => self::A, 'astra/js/a.js' => strtoupper(self::B), 'other/x.php' => self::A, 'astra/../evil.php' => self::A, 'astra/bad.php' => 'nothex'];
        $sums = T::sums($entries, 'astra');
        $this->assertSame(['header.php' => [self::A], 'js/a.js' => [self::B]], $sums, 'only this theme\'s files, safe paths, valid hashes');
        $this->assertNull(T::sums(['other/x.php' => self::A], 'astra'), 'a ZIP of another theme');
        $this->assertSame($sums, T::parse(T::encode('astra', '4.8', (array) $sums), 'astra'), 'what is kept on disk reads back');
        $this->assertNull(T::parse(T::encode('astra', '4.8', (array) $sums), 'kadence'));
    }

    public function test_modified_and_extra_theme_files(): void
    {
        $out = PluginFiles::deviations('astra', ['header.php' => [self::A], 'readme.txt' => [self::A]], ['header.php' => self::B, 'readme.txt' => self::B], ['header.php', 'inc/x.php'], ['inc/x.php' => true], Diff::THEME_FILE);
        $this->assertSame([
            Diff::THEME_FILE . '|astra/header.php' => ['fp' => 'modified:' . substr(self::B, 0, 48), 'danger' => true],
            Diff::THEME_FILE . '|astra/inc/x.php' => ['fp' => 'extra', 'danger' => true],
        ], $out);
    }

    public function test_themes_not_on_wordpress_org_are_watched(): void
    {
        $out = T::own('mytheme', ['header.php' => self::A, 'style.css' => self::A, 'js/app.js' => self::B, 'parts/footer.html' => self::B], ['header.php' => false]);
        $this->assertSame([
            Diff::THEME_FILE . '|mytheme/header.php' => ['fp' => 'own:' . substr(self::A, 0, 48), 'danger' => false],
            Diff::THEME_FILE . '|mytheme/js/app.js' => ['fp' => 'own:' . substr(self::B, 0, 48), 'danger' => false],
            Diff::THEME_FILE . '|mytheme/parts/footer.html' => ['fp' => 'own:' . substr(self::B, 0, 48), 'danger' => false],
        ], $out, 'code and block templates (they can carry a <script>); a stylesheet does not run');
        $out = PluginFiles::deviations('tt5', ['parts/footer.html' => [self::A]], ['parts/footer.html' => self::B], [], [], Diff::THEME_FILE);
        $this->assertArrayHasKey(Diff::THEME_FILE . '|tt5/parts/footer.html', $out, 'a modified template of a wordpress.org theme');
        $this->assertTrue(T::isOwn('own:abc'));
        $this->assertFalse(T::isOwn('modified:abc'));
    }
}
