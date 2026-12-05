<?php
declare(strict_types=1);

namespace Tests\Unit;

use DracoInsomnis\Guardia\UploadsRules;
use PHPUnit\Framework\TestCase;

/** The media folder's section (5-dic-2026): PHP never runs from the web there; what plugins wrote stays. */
final class GuardiaUploadsRulesTest extends TestCase
{
    /** What Smush leaves in uploads/.htaccess on cursosyclasesderepaso.es. */
    private const SMUSH = "\n# BEGIN SMUSH-WEBP\n# Las directivas (líneas) entre «BEGIN SMUSH-WEBP» y «END SMUSH-WEBP» son\n# generadas dinámicamente.\n\n# END SMUSH-WEBP\n";

    /** @return array<string, array{0: string, 1: bool}> */
    public static function names(): array
    {
        return [
            'php' => ['shell.php', true],
            'upper case' => ['SHELL.PHP', true],
            'php7' => ['x.php7', true],
            'phtml' => ['x.phtml', true],
            'phar' => ['x.phar', true],
            'pht' => ['x.pht', true],
            'phps' => ['x.phps', true],
            'double extension' => ['photo.php.jpg', true],
            'image' => ['photo.jpg', false],
            'webp' => ['portada-11-edit.webp', false],
            'pdf' => ['programa.pdf', false],
            'php in the name, not the extension' => ['php-logo.png', false],
            'phpbb export' => ['phpbb.zip', false],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('names')]
    public function test_which_files_are_refused(string $name, bool $denied): void
    {
        $this->assertSame($denied, UploadsRules::denies($name));
    }

    public function test_the_section_goes_first_and_keeps_what_plugins_wrote(): void
    {
        $out = UploadsRules::apply(self::SMUSH);
        $this->assertStringStartsWith(UploadsRules::BEGIN . "\n", $out);
        $this->assertStringContainsString("# BEGIN SMUSH-WEBP\n", $out);
        $this->assertStringContainsString('Require all denied', $out);
        $this->assertStringContainsString('Deny from all', $out);
        $this->assertTrue(UploadsRules::has($out));
        // Writing it twice changes nothing.
        $this->assertSame($out, UploadsRules::apply($out));
    }

    public function test_taking_it_out_leaves_the_file_as_it_was(): void
    {
        $this->assertSame(ltrim(self::SMUSH, "\n"), UploadsRules::strip(UploadsRules::apply(self::SMUSH)));
        $this->assertSame('', UploadsRules::strip(UploadsRules::apply('')));
        $this->assertFalse(UploadsRules::has(self::SMUSH));
    }

    public function test_the_server_reads_the_same_pattern_the_tests_check(): void
    {
        $this->assertStringContainsString('<FilesMatch "' . UploadsRules::PATTERN . '">', UploadsRules::section());
    }
}
