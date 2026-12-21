<?php

declare(strict_types=1);

namespace Tests\Unit;

use DracoInsomnis\Guardia\Alerts;
use DracoInsomnis\Guardia\Diff;
use DracoInsomnis\Guardia\Origin;
use DracoInsomnis\Guardia\Seal;
use PHPUnit\Framework\TestCase;

/** Where a change comes from (docs/adr/0024, points 1, 4 and 7). */
final class GuardiaOriginTest extends TestCase
{
    private const SHOP = 'plugin|shop/shop.php';
    private const NOT_ASKED = ['confirmed_with' => ''];
    private const CRON = ['via' => 'cron', 'user_id' => 0, 'confirmed_with' => ''];

    /** @param array<string, mixed> $with @return array<string, mixed> a completed, confirmed operation */
    private static function op(int $id, string $op, array $with = []): array
    {
        return $with + ['id' => $id, 'kind' => 'plugin', 'op' => $op, 'target' => 'shop', 'detail' => '', 'version_after' => '2.0', 'digest' => 'D' . $id, 'file_sha' => '', 'user_id' => 7, 'via' => 'dashboard', 'confirmed_with' => 'passkey', 'state' => Origin::DONE];
    }

    /**
     * @param list<array<string, mixed>> $rows newest first
     * @param array<string, mixed> $now
     */
    private static function origin(string $id, string $event, array $rows, array $now = [], string $fp = '2.0', string $was = '1.0'): string
    {
        return Origin::decide(['id' => $id, 'event' => $event, 'fp' => $fp], $was, $rows, $now + ['digest' => 'D' . ($rows[0]['id'] ?? 0), 'file' => '', 'official' => false, 'org' => false])[0];
    }

    public function test_an_update_by_who_confirmed_it_and_by_who_did_not(): void
    {
        $up = static fn (array $with, array $now = []): string => self::origin(self::SHOP, Diff::CHANGED, [self::op(3, 'update', $with)], $now);
        $this->assertSame(Origin::CONFIRMED, $up([]));
        $this->assertSame(Origin::PERSON, $up(self::NOT_ASKED));
        $this->assertSame(Origin::DECLARED, $up(self::CRON));
        $this->assertSame(Origin::OFFICIAL, $up(self::CRON, ['official' => true]));
        $this->assertSame(Origin::OFFICIAL, $up(self::NOT_ASKED, ['official' => true]));
        $this->assertSame(Origin::DECLARED, $up(['via' => 'cli'] + self::CRON, ['official' => true]), 'the command line is always listed');
        $this->assertSame(Origin::UNCONFIRMED, $up(['via' => 'web'] + self::CRON), 'nobody logged in');
    }

    public function test_the_files_decide_not_the_clock(): void
    {
        $row = [self::op(3, 'update')];
        $this->assertSame(Origin::UNCONFIRMED, self::origin(self::SHOP, Diff::CHANGED, $row, ['digest' => 'other']), 'something was touched after it');
        $this->assertSame(Origin::UNCONFIRMED, self::origin(self::SHOP, Diff::CHANGED, $row, ['digest' => '']), 'could not be read');
        $this->assertSame(Origin::UNCONFIRMED, self::origin(self::SHOP, Diff::CHANGED, $row, [], '2.1'), 'another version than the one it left');
        $this->assertSame(Origin::UNCONFIRMED, self::origin(self::SHOP, Diff::CHANGED, []));
        $this->assertSame(Origin::OFFICIAL, self::origin(self::SHOP, Diff::CHANGED, [], ['official' => true]));
        $this->assertSame(Origin::UNCONFIRMED, self::origin(self::SHOP, Diff::CHANGED, [self::op(3, 'update', ['state' => 'partial', 'digest' => ''])], ['digest' => '']));
    }

    public function test_a_downgrade_is_never_official(): void
    {
        $this->assertSame(Origin::UNCONFIRMED, self::origin(self::SHOP, Diff::CHANGED, [], ['official' => true], '1.9', '1.10'));
        foreach (['cron', 'cli', 'dashboard'] as $via) {
            $this->assertSame(Origin::UNCONFIRMED, self::origin(self::SHOP, Diff::CHANGED, [self::op(3, 'update', ['via' => $via, 'version_after' => '1.9'] + self::NOT_ASKED)], ['official' => true], '1.9', '1.10'), $via);
        }
        $this->assertSame(Origin::CONFIRMED, self::origin(self::SHOP, Diff::CHANGED, [self::op(3, 'update', ['version_after' => '1.9'])], [], '1.9', '1.10'));
    }

    public function test_a_plugin_that_starts_running_needs_its_activation(): void
    {
        $this->assertSame(Origin::UNCONFIRMED, self::origin(self::SHOP, Diff::NEW, [], ['official' => true]), 'copied by FTP and switched on in the database, even an official one');
        $this->assertSame(Origin::UNCONFIRMED, self::origin(self::SHOP, Diff::NEW, [self::op(3, 'install')]), 'installed, but nobody activated it');
        $this->assertSame(Origin::CONFIRMED, self::origin(self::SHOP, Diff::NEW, [self::op(4, 'activate'), self::op(3, 'install')]));
        $this->assertSame(Origin::UNCONFIRMED, self::origin(self::SHOP, Diff::BACK, [self::op(5, 'delete'), self::op(4, 'activate')]), 'deleted afterwards: that activation explains nothing');
        $this->assertSame(Origin::CONFIRMED, self::origin(self::SHOP, Diff::CHANGED, [self::op(5, 'activate'), self::op(3, 'update')]), 'what is there is what the last operation left');
    }

    public function test_one_file(): void
    {
        $id = 'plugin_file|shop/inc/a.php';
        $edit = self::op(5, 'edit', ['detail' => 'shop/inc/a.php', 'file_sha' => 'F']);
        $this->assertSame(Origin::CONFIRMED, self::origin($id, Diff::NEW, [$edit], ['file' => 'F']));
        $this->assertSame(Origin::UNCONFIRMED, self::origin($id, Diff::NEW, [$edit], ['file' => 'G']), 'edited by FTP after the editor');
        $other = self::op(6, 'edit', ['detail' => 'shop/inc/b.php', 'file_sha' => 'H']);
        $this->assertSame(Origin::CONFIRMED, self::origin($id, Diff::NEW, [$other, $edit], ['file' => 'F']));
        $this->assertSame(Origin::UNCONFIRMED, self::origin($id, Diff::NEW, [$other], ['file' => 'H']), 'the edit of another file does not speak for this one');
        $this->assertSame(Origin::UNCONFIRMED, self::origin($id, Diff::NEW, [self::op(7, 'activate')]), 'nor does the activation of the plugin');
        $this->assertSame(Origin::CONFIRMED, self::origin($id, Diff::NEW, [self::op(8, 'install')], ['org' => true]), 'uploaded with that file inside');
        $auto = self::op(9, 'update', self::CRON);
        $this->assertSame(Origin::UNCONFIRMED, self::origin($id, Diff::NEW, [$auto], ['org' => true]), 'an automatic update that left something that is not the official file');
        $theme = ['kind' => 'theme', 'target' => 'look', 'detail' => 'functions.php', 'file_sha' => 'F'];
        $this->assertSame(Origin::CONFIRMED, self::origin('theme_file|look/functions.php', Diff::CHANGED, [self::op(9, 'edit', $theme)], ['file' => 'F']));
        $this->assertSame(Origin::DECLARED, self::origin('theme_file|look/a.php', Diff::NEW, [$auto]), 'a theme with no official copy');
    }

    public function test_a_file_touched_before_a_later_operation_is_not_covered_by_it(): void
    {
        // Updated (3), touched by FTP, then another file edited in the dashboard (6): the digest of the whole
        // folder matches again, but the update did not leave that file.
        $rows = [self::op(6, 'edit', ['detail' => 'shop/inc/b.php', 'file_sha' => 'H']), self::op(3, 'update')];
        $this->assertSame(Origin::UNCONFIRMED, self::origin('plugin_file|shop/inc/a.php', Diff::NEW, $rows, ['org' => true]));
        $rows = [self::op(6, 'activate'), self::op(3, 'update')];
        $this->assertSame(Origin::UNCONFIRMED, self::origin('plugin_file|shop/inc/a.php', Diff::NEW, $rows, ['org' => true]));
        $rows = [self::op(6, 'activate', ['digest' => 'D3']), self::op(3, 'update')];
        $this->assertSame(Origin::CONFIRMED, self::origin('plugin_file|shop/inc/a.php', Diff::NEW, $rows, ['digest' => 'D3', 'org' => true]), 'nothing was touched in between');
    }

    public function test_what_no_operation_explains(): void
    {
        foreach (['core|wp-login.php', 'mu_plugin|x.php', 'dropin|db.php', 'critical|wp-config.php', 'upload_php|x.php'] as $id) {
            $this->assertSame(Origin::UNCONFIRMED, self::origin($id, Diff::NEW, [self::op(3, 'install')]), $id);
        }
        foreach (['cron|x', 'db|post/1', 'page|home', 'exposure|.env'] as $id) {
            $this->assertSame('', self::origin($id, Diff::NEW, []), $id);
        }
        $this->assertSame('', self::origin('admin|ana', Diff::CHANGED, []), 'a new e-mail address');
    }

    public function test_an_administrator_and_wordpress(): void
    {
        $role = self::op(3, 'role', ['kind' => 'user', 'target' => 'ana']);
        $this->assertSame(Origin::CONFIRMED, self::origin('admin|ana', Diff::NEW, [$role]));
        $this->assertSame(Origin::UNCONFIRMED, self::origin('admin|ana', Diff::NEW, [$role], ['digest' => 'more roles']));
        $core = self::op(3, 'update', ['kind' => 'core', 'target' => 'wordpress', 'digest' => '', 'version_after' => '7.3']);
        $this->assertSame(Origin::CONFIRMED, self::origin(Origin::CORE_ID, Diff::CHANGED, [$core], ['digest' => ''], '7.3', '7.2'));
        $this->assertSame(Origin::UNCONFIRMED, self::origin(Origin::CORE_ID, Diff::CHANGED, [$core], ['digest' => ''], '7.1', '7.2'));
    }

    public function test_a_result_not_read_yet_is_being_checked(): void
    {
        $this->assertSame(Origin::CHECKING, self::origin(self::SHOP, Diff::CHANGED, [self::op(3, 'update', ['state' => Origin::PENDING, 'version_after' => ''])]));
        $this->assertSame(Origin::CHECKING, self::origin(self::SHOP, Diff::CHANGED, [self::op(3, 'update')], ['digest' => null]), 'no time to read it');
        $this->assertSame(Origin::OFFICIAL, self::origin(self::SHOP, Diff::CHANGED, [self::op(3, 'update')], ['digest' => null, 'official' => true]));
    }

    public function test_the_level_only_goes_up(): void
    {
        $this->assertSame(Diff::MEDIUM, Origin::severity(Diff::PLUGIN, Origin::UNCONFIRMED, Diff::INFO));
        $this->assertSame(Diff::MEDIUM, Origin::severity(Diff::VERSION, Origin::UNCONFIRMED, Diff::INFO));
        $this->assertSame(Diff::HIGH, Origin::severity(Diff::PLUGIN_FILE, Origin::CONFIRMED, Diff::HIGH), 'a confirmed plugin with dangerous code');
        $this->assertSame(Diff::HIGH, Origin::severity(Diff::PLUGIN, Origin::UNCONFIRMED, Diff::HIGH));
        $this->assertSame(Diff::INFO, Origin::severity(Diff::PLUGIN, Origin::BEFORE, Diff::INFO));
        $this->assertSame(Diff::INFO, Origin::severity(Diff::UPLOAD_PHP, Origin::UNCONFIRMED, Diff::INFO), 'an empty index.php stays a note');
    }

    public function test_targets(): void
    {
        $this->assertSame(['plugin', 'hello.php'], Origin::target('plugin|hello.php'));
        $this->assertSame(['plugin', 'shop'], Origin::target('plugin_file|shop/a/b.php'));
        $this->assertSame(['theme', 'look'], Origin::target(Origin::themeId('look')));
        $this->assertSame(['core', 'wordpress'], Origin::target(Origin::CORE_ID));
        $this->assertSame(['', ''], Origin::target('critical|wp-config.php'));
    }

    public function test_the_email(): void
    {
        $e = static fn (string $id, string $severity, string $origin, bool $danger = false): array => ['id' => $id, 'event' => Diff::NEW, 'state' => Diff::PRESENT, 'back' => 0, 'severity' => $severity, 'fp' => '', 'origin' => $origin, 'danger' => $danger];
        $quiet = [$e('plugin|a/a.php', Diff::INFO, Origin::CONFIRMED), $e('admin|ana', Diff::HIGH, Origin::CONFIRMED), $e('version|core', Diff::INFO, Origin::OFFICIAL)];
        $this->assertSame([], Alerts::worth($quiet, false), 'they never cause an e-mail');
        $this->assertSame(3, Alerts::settled($quiet));
        $out = Alerts::worth([...$quiet, $e('plugin|cli/a.php', Diff::INFO, Origin::DECLARED), $e('plugin|ana/a.php', Diff::INFO, Origin::PERSON), $e('plugin|x/x.php', Diff::MEDIUM, Origin::UNCONFIRMED),
            $e('db|post/1', Diff::HIGH, ''), $e('plugin_file|b/b.php', Diff::HIGH, Origin::CONFIRMED, true), $e('upload_php|index.php', Diff::INFO, Origin::UNCONFIRMED)], false);
        $this->assertSame(['db|post/1', 'plugin_file|b/b.php', 'plugin|x/x.php', 'plugin|ana/a.php', 'plugin|cli/a.php'], array_column($out, 'id'));
    }

    public function test_an_emptied_row_keeps_its_place_in_the_chain(): void
    {
        $f = ['id', 'who'];
        $a = ['id' => 1, 'who' => 'ana'];
        $a['seal'] = Seal::next('', $a, $f);
        $b = ['id' => 2, 'who' => 'eva'];
        $b['seal'] = Seal::next($a['seal'], $b, $f);
        $a['who'] = '';
        $this->assertSame(1, Seal::verify([$a, $b], $b['seal'], $f)['broken'], 'emptied without a note of it');
        $this->assertSame(0, Seal::verify([['emptied' => true] + $a, $b], $b['seal'], $f)['broken']);
    }
}
