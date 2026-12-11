<?php
declare(strict_types=1);

namespace Tests\Unit;

use DracoInsomnis\Guardia\BlockRules as B;
use PHPUnit\Framework\TestCase;

/** Guardia's .htaccess section (docs/adr/0002): exact paths, at the top, nothing else touched. */
final class GuardiaBlockRulesTest extends TestCase
{
    private const WP = "# BEGIN WordPress\n<IfModule mod_rewrite.c>\nRewriteEngine On\nRewriteBase /\nRewriteRule ^index\\.php$ - [L]\n</IfModule>\n# END WordPress\n";

    public function test_one_exact_path_per_rule(): void
    {
        $this->assertSame('RewriteRule ^wp-content/uploads/2026/11/shell\.php$ - [F,L]', B::rule('wp-content/uploads/2026/11/shell.php'));
        $this->assertSame('RewriteRule ^wp-admin/x-y~z@w\+1\.php$ - [F,L]', B::rule('wp-admin/x-y~z@w+1.php'), 'regex characters are escaped');
        foreach (['../wp-config.php', '/etc/passwd', 'a b.php', 'x(1).php', 'x$.php', "x\n.php", 'a/../b.php', 'ñ.php', ''] as $bad) {
            $this->assertNull(B::rule($bad), $bad);
        }
    }

    public function test_the_section_goes_first_and_the_rest_is_kept(): void
    {
        $out = B::apply(self::WP, B::section(['wp-content/uploads/a.php']));
        $this->assertStringStartsWith(B::BEGIN . "\n", $out);
        $this->assertStringEndsWith(self::WP, $out, "WordPress's rules stay as they were");
        $this->assertSame(['wp-content/uploads/a.php'], B::paths($out));
    }

    public function test_rewriting_replaces_the_section_and_lifting_the_last_block_removes_it(): void
    {
        $one = B::apply(self::WP, B::section(['wp-content/uploads/a.php']));
        $two = B::apply($one, B::section(['wp-content/uploads/a.php', 'wp-content/uploads/b.php', 'wp-content/uploads/a.php']));
        $this->assertSame(1, substr_count($two, B::BEGIN), 'one section only');
        $this->assertSame(['wp-content/uploads/a.php', 'wp-content/uploads/b.php'], B::paths($two), 'no duplicates');
        $this->assertSame(self::WP, B::apply($two, B::section([])), 'back to the original file');
        $this->assertSame('', B::apply(B::section(['x.php']), ''), 'a file that only had the section becomes empty');
    }

    public function test_an_unsafe_path_never_reaches_the_file(): void
    {
        $this->assertSame('', B::section(['../x.php', 'a b.php']));
        $this->assertSame(['ok.php'], B::paths(B::section(['ok.php', '../x.php'])));
    }

    public function test_one_line_hides_every_plugin_and_theme_readme(): void
    {
        $out = B::apply(self::WP, B::section(['.env', B::NO_READMES, B::NO_READMES]));
        $this->assertSame(1, substr_count($out, B::READMES_RULE), 'written once');
        $this->assertSame([B::NO_READMES, '.env'], B::paths($out), 'read back, so it can be lifted');
        $this->assertSame(['.env'], B::paths(B::apply($out, B::section(['.env']))), 'lifted');
        foreach (['wp-content/plugins/draco-insomnis/readme.txt', 'wp/wp-content/plugins/x/README.TXT', 'wp-content/themes/divi/changelog.md', 'app/plugins/a/draco/draco-insomnis/readme.txt'] as $p) {
            $this->assertMatchesRegularExpression(B::READMES_PATTERN, $p, $p);
        }
        foreach (['readme.html', 'wp-content/plugins/readme.txt', 'wp-content/uploads/readme.txt', 'wp-content/plugins/x/readme.php', 'wp-content/plugins/x/readme.txt.bak'] as $p) {
            $this->assertDoesNotMatchRegularExpression(B::READMES_PATTERN, $p, $p);
        }
    }

    public function test_strip_leaves_other_sections_alone(): void
    {
        $other = "# BEGIN LSCACHE\nX\n# END LSCACHE\n";
        $this->assertSame($other . self::WP, B::strip(B::section(['a.php']) . $other . self::WP));
        $this->assertSame($other, B::strip($other));
    }
}
