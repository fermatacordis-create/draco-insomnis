<?php
declare(strict_types=1);

namespace Tests\Unit;

use DracoInsomnis\Guardia\Diff;
use DracoInsomnis\Guardia\QuarantineEntry as Q;
use DracoInsomnis\Guardia\Remediation as R;
use PHPUnit\Framework\TestCase;

/** Guardia's quarantine (docs/adr/0002): names on disk, the record, and the path checks. */
final class GuardiaQuarantineEntryTest extends TestCase
{
    private const SHA = 'a3f1c2d4e5b6a7980123456789abcdef0123456789abcdef0123456789abcdef';

    private static function rec(array $over = []): array
    {
        return $over + ['item' => 7, 'item_hash' => sha1('upload_php|2026/11/x.php'), 'kind' => Diff::UPLOAD_PHP, 'key' => '2026/11/x.php', 'path' => '/home/u/public_html/wp-content/uploads/2026/11/x.php', 'size' => 120, 'perms' => 0644, 'sha256' => self::SHA, 'at' => '2026-11-29 12:00:00', 'by' => 1, 'where' => 'outside'];
    }

    public function test_names_on_disk(): void
    {
        $this->assertSame('7-' . self::SHA, Q::base(7, self::SHA));
        $this->assertSame(['item' => 7, 'sha256' => self::SHA, 'part' => 'file'], Q::parseName('7-' . self::SHA . '.quarantined'));
        $this->assertSame('record', Q::parseName('7-' . self::SHA . '.json')['part']);
        foreach (['index.html', '.htaccess', '7-' . self::SHA . '.php', 'x-' . self::SHA . '.json', '7-abc.json', '7-' . self::SHA . '.json.bak'] as $other) {
            $this->assertNull(Q::parseName($other), $other);
        }
    }

    public function test_a_key_cannot_climb_out_of_its_folder(): void
    {
        foreach (['2026/11/x.php', 'shell.php', 'wp-admin/includes/x.php', 'db.php', 'a/.hidden.php'] as $ok) {
            $this->assertTrue(Q::safeKey($ok), $ok);
        }
        foreach (['', '../wp-config.php', '2026/../../x.php', '/etc/passwd', 'a//b.php', './x.php', 'a\\b.php', "x.php\0.jpg", 'C:/x.php'] as $bad) {
            $this->assertFalse(Q::safeKey($bad), $bad);
        }
    }

    public function test_inside(): void
    {
        $this->assertTrue(Q::inside('/home/u/uploads', '/home/u/uploads/2026/x.php'));
        $this->assertFalse(Q::inside('/home/u/uploads', '/home/u/uploads'), 'the folder itself');
        $this->assertFalse(Q::inside('/home/u/uploads', '/home/u/uploads-old/x.php'), 'a sibling with the same start');
        $this->assertFalse(Q::inside('/home/u/uploads', '/home/u/x.php'));
        $this->assertFalse(Q::inside('/', '/etc/passwd'), 'never the whole disk');
    }

    public function test_the_record_round_trips_and_refuses_tampering(): void
    {
        $this->assertSame(self::rec(), Q::parseRecord(Q::record(self::rec())));
        $this->assertNull(Q::parseRecord('{'));
        $this->assertNull(Q::parseRecord(str_replace('"v": 1', '"v": 2', Q::record(self::rec()))), 'unknown version');
        $this->assertNull(Q::parseRecord(Q::record(self::rec(['key' => '../../wp-config.php']))), 'a key that climbs out');
        $this->assertNull(Q::parseRecord(Q::record(self::rec(['sha256' => 'abc']))));
        $this->assertNull(Q::parseRecord(Q::record(self::rec(['item' => '7']))), 'types are checked');
    }

    public function test_permissions_given_back(): void
    {
        $this->assertSame(0644, Q::restorePerms(0644));
        $this->assertSame(0755, Q::restorePerms(0777), 'never writable by everyone');
        $this->assertSame(0600, Q::restorePerms(0600));
        $this->assertSame(0644, Q::restorePerms(0111), 'not left unreadable by its owner');
    }

    public function test_the_package_manifest_lists_and_checks_everything_in_the_zip(): void
    {
        $file = "<?php echo 'x';\n";
        $rec = self::rec(['sha256' => hash('sha256', $file)]);
        $contents = ['files/2026/11/x.php' => $file, 'observations.json' => '[]'];
        $m = Q::manifest($rec, $contents, ['draco' => '0.1.49', 'wordpress' => '7.1.5'], '2026-11-29 13:00:00');
        $this->assertSame(['files/2026/11/x.php', 'observations.json'], array_keys($m['files']));
        $this->assertSame('0644', $m['item']['perms']);
        $this->assertTrue(Q::intact($m, $contents));

        $this->assertFalse(Q::intact($m, ['files/2026/11/x.php' => $file . ' ', 'observations.json' => '[]']), 'a changed file');
        $this->assertFalse(Q::intact($m, $contents + ['extra.php' => '']), 'something added');
        $this->assertFalse(Q::intact($m, ['observations.json' => '[]']), 'the file missing');
        $m['item']['sha256'] = str_repeat('0', 64);
        $this->assertFalse(Q::intact($m, $contents), 'not the file that was quarantined');
    }

    public function test_folders_in_mu_plugins_are_not_moved(): void
    {
        $this->assertSame([], R::allowed(Diff::MU_PLUGIN, 'folder', Diff::PRESENT, R::NONE), 'only the loader file is acted on');
        $this->assertSame([R::QUARANTINE], R::allowed(Diff::MU_PLUGIN, 'abc', Diff::PRESENT, R::NONE));
    }
}
