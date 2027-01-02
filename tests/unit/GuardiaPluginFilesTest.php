<?php
declare(strict_types=1);

namespace Tests\Unit;

use DracoInsomnis\Guardia\Diff;
use DracoInsomnis\Guardia\PluginFiles as P;
use PHPUnit\Framework\TestCase;

/** Plugin files against wordpress.org (docs/adr/0004). */
final class GuardiaPluginFilesTest extends TestCase
{
    private const A = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
    private const B = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
    private const C = 'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc';

    private static function answer(): string
    {
        return (string) json_encode([
            'plugin' => 'akismet', 'version' => '5.3', 'source' => 'https://plugins.svn.wordpress.org/akismet/tags/5.3/',
            'zip' => 'https://downloads.wordpress.org/plugins/akismet.5.3.zip',
            'files' => [
                'akismet.php' => ['md5' => 'x', 'sha256' => self::A],
                'class.akismet.php' => ['md5' => 'x', 'sha256' => [self::B, self::C]],
                'readme.txt' => ['md5' => 'x', 'sha256' => self::C],
                '_inc/akismet.js' => ['md5' => 'x', 'sha256' => self::A],
                '../evil.php' => ['md5' => 'x', 'sha256' => self::A],
                'nosha.php' => ['md5' => 'x'],
            ],
        ]);
    }

    public function test_the_answer_of_wordpress_org(): void
    {
        $sums = P::parse(self::answer(), 'akismet');
        $this->assertNotNull($sums);
        $this->assertSame('https://plugins.svn.wordpress.org/akismet/tags/5.3/', $sums['source']);
        $this->assertSame([self::B, self::C], $sums['files']['class.akismet.php'], 'several official values are all accepted');
        $this->assertArrayNotHasKey('../evil.php', $sums['files'], 'a path that leaves the folder is dropped');
        $this->assertArrayNotHasKey('nosha.php', $sums['files'], 'without a SHA-256 there is nothing to check it with');
        $this->assertNull(P::parse(self::answer(), 'jetpack'), 'the answer of another plugin');
        $this->assertNull(P::parse('{"plugin":"akismet","files":{"a.php":{"sha256":"' . self::A . '"}},"source":"https://evil.example/akismet/"}', 'akismet'), 'a source that is not the official repository');
        $this->assertNull(P::parse('not json', 'akismet'));
        $this->assertSame(['https://plugins.svn.wordpress.org/akismet/tags/5.3/'], $sums['sources']);
    }

    public function test_an_answer_with_several_sources(): void
    {
        // As hello-dolly 1.7.2 answers: the same files were published as 1.7.2 and 1.7.3.
        $json = (string) json_encode([
            'plugin' => 'hello-dolly', 'version' => '1.7.2',
            'source' => ['https://plugins.svn.wordpress.org/hello-dolly/tags/1.7.3/', 'https://plugins.svn.wordpress.org/hello-dolly/tags/1.7.2/', 'https://evil.example/hello-dolly/'],
            'zip' => ['https://downloads.wordpress.org/plugins/hello-dolly.1.7.2.zip'],
            'files' => ['hello.php' => ['md5' => 'x', 'sha256' => self::A], 'readme.txt' => ['md5' => ['x', 'y'], 'sha256' => [self::B, self::C]]],
        ]);
        $sums = P::parse($json, 'hello-dolly');
        $this->assertNotNull($sums);
        $this->assertSame('https://plugins.svn.wordpress.org/hello-dolly/tags/1.7.2/', $sums['source'], 'the folder of this version first');
        $this->assertSame(['https://plugins.svn.wordpress.org/hello-dolly/tags/1.7.2/', 'https://plugins.svn.wordpress.org/hello-dolly/tags/1.7.3/'], $sums['sources'], 'a foreign source is dropped');
        $this->assertSame([self::B, self::C], $sums['files']['readme.txt']);
    }

    public function test_modified_and_extra_files(): void
    {
        $sums = (array) P::parse(self::answer(), 'akismet');
        $actual = ['akismet.php' => self::A, 'class.akismet.php' => self::C, 'readme.txt' => self::A, '_inc/akismet.js' => self::B];
        $php = ['akismet.php', 'class.akismet.php', 'wp-cache.php', 'views/notice.php'];
        $out = P::deviations('akismet', $sums['files'], $actual, $php, ['wp-cache.php' => true]);
        $this->assertSame([
            Diff::PLUGIN_FILE . '|akismet/_inc/akismet.js' => ['fp' => 'modified:' . substr(self::B, 0, 48), 'danger' => true],
            Diff::PLUGIN_FILE . '|akismet/wp-cache.php' => ['fp' => 'extra', 'danger' => true],
            Diff::PLUGIN_FILE . '|akismet/views/notice.php' => ['fp' => 'extra', 'danger' => false],
        ], $out, 'a changed readme is no threat; the second official value of a file is fine');
        foreach ($out as $item) {
            $this->assertLessThanOrEqual(64, strlen($item['fp']), 'fits the fingerprint column');
        }
    }

    public function test_a_plugin_that_publishes_its_own_list(): void
    {
        // docs/adr/0025: OPNV is not on wordpress.org; its list has the same shape and no files one by one.
        $slug = 'optimizador-pro-notoriusvision';
        $this->assertTrue(P::isOwn($slug));
        $this->assertFalse(P::isOwn('akismet'));
        $this->assertSame('https://downloads.notoriusvision.com/opnv/wp-swnv/checksums/1.0.517.json', P::sumsUrl($slug, '1.0.517'));
        $this->assertSame('', P::sumsUrl($slug, '1.0.517/../../x'), 'the version is checked as for wordpress.org');
        $json = (string) json_encode(['plugin' => $slug, 'version' => '1.0.517', 'source' => [], 'files' => [
            'optimizador-pro-notoriusvision.php' => ['md5' => 'x', 'sha256' => self::A],
            'assets/js/a.js' => ['md5' => 'x', 'sha256' => self::B],
        ]]);
        $sums = P::parse($json, $slug);
        $this->assertNotNull($sums);
        $this->assertSame('', $sums['source'], 'nothing to put a file back from');
        $this->assertSame([], $sums['sources']);
        $this->assertSame([self::A], $sums['files']['optimizador-pro-notoriusvision.php']);
        $evil = (string) json_encode(['plugin' => $slug, 'source' => 'https://evil.example/x/', 'files' => ['a.php' => ['sha256' => self::A]]]);
        $this->assertSame('', P::parse($evil, $slug)['source'] ?? 'missing', 'a source elsewhere is never used');
        $this->assertNull(P::parse((string) json_encode(['plugin' => 'akismet', 'source' => [], 'files' => ['a.php' => ['sha256' => self::A]]]), 'akismet'), 'a wordpress.org plugin still needs its repository');
        $this->assertSame([], P::deviations($slug, $sums['files'], ['optimizador-pro-notoriusvision.php' => self::A, 'assets/js/a.js' => self::B], ['optimizador-pro-notoriusvision.php']), 'equal to the list: nothing to report');
    }

    public function test_slugs_and_addresses(): void
    {
        $this->assertSame('akismet', P::slugOf('akismet/akismet.php'));
        $this->assertSame('', P::slugOf('hello.php'), 'a single-file plugin has no folder to compare');
        $this->assertSame('', P::slugOf('../x/y.php'));
        $this->assertSame('https://downloads.wordpress.org/plugin-checksums/akismet/5.3.json', P::sumsUrl('akismet', '5.3'));
        $this->assertSame('', P::sumsUrl('akismet', '5.3/../../x'));
        $this->assertSame('', P::sumsUrl('Akismet?x=1', '5.3'));
        $this->assertSame('', P::officialUrl('https://plugins.svn.wordpress.org/akismet/tags/5.3/', '_inc/a b.js'), 'an unusual name is not fetched');
        $this->assertSame('https://plugins.svn.wordpress.org/akismet/tags/5.3/class.akismet.php', P::officialUrl('https://plugins.svn.wordpress.org/akismet/tags/5.3/', 'class.akismet.php'));
        $this->assertSame('', P::officialUrl('https://plugins.svn.wordpress.org/akismet/tags/5.3/', '../../other/x.php'));
        $this->assertSame('', P::officialUrl('https://evil.example/', 'x.php'));
        $this->assertTrue(P::checked('a/.htaccess'));
        $this->assertTrue(P::checked('.htaccess'));
        $this->assertFalse(P::checked('readme.txt'));
    }
}
