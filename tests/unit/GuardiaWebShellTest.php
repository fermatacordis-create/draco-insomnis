<?php
declare(strict_types=1);

namespace Tests\Unit;

use DracoInsomnis\Guardia\WebShell;
use PHPUnit\Framework\TestCase;

/** The only rule Guardia acts on by itself (docs/adr/0002): a known web shell's name or marks AND dangerous calls. */
final class GuardiaWebShellTest extends TestCase
{
    private const EVIL = '<?php if (isset($_POST["c"])) { system($_POST["c"]); }';

    public function test_a_known_name_with_dangerous_calls(): void
    {
        foreach (['2026/11/wso.php', 'c99.php', 'r57.phtml', 'alfa-shell.php', 'shell.php', 'b374k2.php', 'IndoXploit.php'] as $name) {
            $this->assertTrue(WebShell::matches($name, self::EVIL), $name);
        }
    }

    public function test_a_known_marker_with_dangerous_calls(): void
    {
        $this->assertTrue(WebShell::matches('2026/11/cache-helper.php', '<?php /* FilesMan */ eval(base64_decode($x));'));
        $this->assertTrue(WebShell::matches('img.php', '<?php $a = "ALFA_DATA"; shell_exec($_GET["x"]);'));
    }

    public function test_never_without_dangerous_calls(): void
    {
        $this->assertFalse(WebShell::matches('shell.php', '<?php // the shell of the theme: only HTML here'), 'a name alone');
        $this->assertFalse(WebShell::matches('notes.php', '<?php echo "We removed FilesMan from the server last week";'), 'a marker alone');
    }

    public function test_never_without_a_known_name_or_marker(): void
    {
        $this->assertFalse(WebShell::matches('2026/11/twig-cache.php', self::EVIL), 'dangerous calls alone are a finding, not an automatic block');
        $this->assertFalse(WebShell::matches('myshell.php', self::EVIL), 'only the exact family names');
        $this->assertFalse(WebShell::matches('shell.php.txt', self::EVIL), 'not a PHP file');
    }
}
