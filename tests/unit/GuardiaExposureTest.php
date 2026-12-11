<?php
declare(strict_types=1);

namespace Tests\Unit;

use DracoInsomnis\Guardia\BlockRules;
use DracoInsomnis\Guardia\Diff;
use DracoInsomnis\Guardia\Exposure as E;
use DracoInsomnis\Guardia\Remediation as R;
use PHPUnit\Framework\TestCase;

/** What the site shows to the web (docs/adr/0005): real exposures found, blocked pages and «not found» pages ignored. */
final class GuardiaExposureTest extends TestCase
{
    private const NOT_FOUND = "<!DOCTYPE html>\n<html><head><title>Page not found</title></head><body>Nothing here.</body></html>";
    private const DRACO_403 = "<!DOCTYPE html><html lang=\"en\"><head><title>Request blocked</title></head><body>This request was stopped for security reasons.</body></html>";

    public function test_a_real_env_file_and_what_is_not_one(): void
    {
        $env = "APP_NAME=Shop\nAPP_KEY=base64:abc\nDB_PASSWORD=secret\n";
        $this->assertTrue(E::env(200, $env));
        $this->assertTrue(E::env(200, "# comment\nexport DB_HOST=localhost\nexport DB_USER=root\n"));
        $this->assertFalse(E::env(403, $env), 'blocked');
        $this->assertFalse(E::env(200, self::NOT_FOUND), 'a «not found» page answered with 200');
        $this->assertFalse(E::env(200, self::DRACO_403));
        $this->assertFalse(E::env(200, "ONLY_ONE=1\n"), 'one line is not enough');
    }

    public function test_a_git_folder(): void
    {
        $this->assertTrue(E::git(200, "ref: refs/heads/main\n"));
        $this->assertTrue(E::git(200, str_repeat('a', 40) . "\n"));
        $this->assertTrue(E::git(200, "[core]\n\trepositoryformatversion = 0\n"));
        $this->assertFalse(E::git(200, self::NOT_FOUND));
        $this->assertFalse(E::git(404, "ref: refs/heads/main\n"));
    }

    public function test_copies_are_recognised_by_name_and_by_what_comes_back(): void
    {
        foreach (['backup.zip', 'db.sql', 'site.tar.gz', 'dump.sql.gz', 'wp-config.php.bak', 'wp-config.php.old', 'wp-config.php~', 'index.php.swp', 'old.tgz'] as $n) {
            $this->assertTrue(E::backupName($n), $n);
        }
        foreach (['index.php', 'wp-config.php', 'robots.txt', 'logo.png', 'readme.html', 'zipcode.php'] as $n) {
            $this->assertFalse(E::backupName($n), $n);
        }
        $this->assertTrue(E::backup(200, "PK\x03\x04" . str_repeat("\0", 30)), 'zip');
        $this->assertTrue(E::backup(200, "\x1f\x8b\x08" . str_repeat("\0", 10)), 'gzip');
        $this->assertTrue(E::backup(200, str_repeat("\0", 257) . 'ustar' . str_repeat("\0", 10)), 'tar');
        $this->assertTrue(E::backup(200, "-- MySQL dump 10.13\n--\nCREATE TABLE `wp_users` (\n"), 'SQL');
        $this->assertTrue(E::backup(200, "<?php\ndefine('DB_PASSWORD', 'x');\n"), 'PHP source shown as text');
        $this->assertFalse(E::backup(200, self::NOT_FOUND));
        $this->assertFalse(E::backup(403, "PK\x03\x04"));
        $this->assertFalse(E::backup(200, ''));
    }

    public function test_copies_with_the_site_secrets(): void
    {
        foreach (['wp-config.php.bak', 'wp-config.php.bak-opnv-cron-20260901T054110Z', 'wp-config.php.pre-smtp-20261103T223053Z', 'db.sql', 'dump.sql.gz'] as $n) {
            $this->assertTrue(E::secretCopy($n), $n);
        }
        foreach (['opnv-release-38532.zip', 'error_log-20261015-1792027864.gz', 'site.tar.gz', 'wp-config.php'] as $n) {
            $this->assertFalse(E::secretCopy($n), $n);
        }
    }

    public function test_folder_lists_user_names_and_versions(): void
    {
        $this->assertTrue(E::listing(200, '<html><head><title>Index of /wp-content/uploads</title></head>'));
        $this->assertFalse(E::listing(200, self::NOT_FOUND));
        $this->assertFalse(E::listing(403, '<title>Index of /x</title>'));
        $this->assertTrue(E::authorRedirect(301, 'https://example.org/author/admin/'));
        $this->assertTrue(E::authorRedirect(302, '/author/jane-doe'));
        $this->assertFalse(E::authorRedirect(200, ''), 'Draco answers the scan with the home page');
        $this->assertFalse(E::authorRedirect(301, 'https://example.org/'));
        $this->assertTrue(E::restUsers(200, '[{"id":1,"name":"Admin","slug":"admin"}]'));
        $this->assertFalse(E::restUsers(200, '[]'));
        $this->assertFalse(E::restUsers(401, '{"code":"rest_forbidden"}'));
        $this->assertFalse(E::restUsers(404, '{"code":"rest_no_route"}'));
        $this->assertSame('WordPress 7.1.5', E::generator('<meta name="generator" content="WordPress 7.1.5" />'));
        $this->assertSame('Elementor 3.25.4; features: e_font_icon_svg', E::generator("<meta name='generator' content='Elementor 3.25.4; features: e_font_icon_svg'>"));
        $this->assertSame('', E::generator('<meta name="generator" content="Site Kit">'), 'no number, nothing said');
        $this->assertSame('PHP/8.3.14', E::poweredBy('PHP/8.3.14'));
        $this->assertSame('', E::poweredBy('ASP.NET'));
        $this->assertTrue(E::readme(200, "<!DOCTYPE html>\n<html><head><title>WordPress &#8250; ReadMe</title>"));
        $this->assertFalse(E::readme(403, '<title>WordPress</title>'));
        $this->assertTrue(E::readme(200, "=== Draco Insomnis ===\nContributors: x\nStable tag: 0.4.7\n"), "a plugin's readme.txt");
        $this->assertTrue(E::readme(200, "=== Theme ===\nRequires at least: 6.5\n"));
        $this->assertFalse(E::readme(200, "=== Draco Insomnis ===\nStable tag: 0.4.7\n</html>"), 'a page, not the file');
        $this->assertFalse(E::readme(200, "Stable tag: 1\n"), 'no header');
        $this->assertFalse(E::readme(403, "=== Draco Insomnis ===\nStable tag: 0.4.7\n"));
        $this->assertTrue(E::pluginReadme('wp-content/plugins/draco-insomnis/readme.txt'));
        $this->assertFalse(E::pluginReadme('readme.html'));
    }

    public function test_fingerprints_and_levels(): void
    {
        $fp = E::fingerprint(E::ENV, '.env');
        $this->assertSame(E::ENV, E::checkOf($fp));
        $this->assertSame('', E::checkOf('modified:abc'));
        $this->assertLessThanOrEqual(64, strlen(E::fingerprint(E::BACKUP, str_repeat('x', 500))));
        $new = static fn (string $fp, bool $danger): string => Diff::compare(['x|y' => ['state' => Diff::PRESENT, 'fp' => 'x', 'back' => 0]], ['exposure|a' => ['fp' => $fp, 'danger' => $danger]], false)[0]['severity'];
        $this->assertSame(Diff::HIGH, $new(E::fingerprint(E::ENV, 'a'), true));
        $this->assertSame(Diff::MEDIUM, $new(E::fingerprint(E::LISTING, 'a'), false));
        $this->assertSame(Diff::INFO, $new(E::fingerprint(E::VERSION, 'a'), false), 'a version string is a note');
    }

    public function test_what_each_exposure_offers(): void
    {
        $x = Diff::EXPOSURE;
        $this->assertSame([R::BLOCK], R::allowed($x, E::fingerprint(E::ENV, 'a'), Diff::PRESENT, R::NONE));
        $this->assertSame([R::BLOCK], R::allowed($x, E::fingerprint(E::GIT, 'a'), Diff::PRESENT, R::NONE));
        $this->assertSame([R::BLOCK, R::QUARANTINE], R::allowed($x, E::fingerprint(E::BACKUP, 'a'), Diff::PRESENT, R::NONE));
        $this->assertSame([R::FIX], R::allowed($x, E::fingerprint(E::USERS, 'a'), Diff::PRESENT, R::NONE));
        $this->assertSame([R::UNFIX], R::allowed($x, E::fingerprint(E::USERS, 'a'), Diff::MISSING, R::FIXED));
        $this->assertSame([R::UNBLOCK], R::allowed($x, E::fingerprint(E::ENV, 'a'), Diff::MISSING, R::BLOCKED));
        $this->assertSame([], R::allowed($x, 'unknown:a', Diff::PRESENT, R::NONE));
        // Blocked or fixed: no longer seen from outside, so not «gone»; seen again, it can be fixed again.
        $this->assertSame(Diff::MISSING, R::stateAfter(Diff::PRESENT, R::BLOCK, $x));
        $this->assertSame(Diff::PRESENT, R::stateAfter(Diff::PRESENT, R::BLOCK), 'a file in uploads stays present when blocked');
        $this->assertSame(Diff::PRESENT, R::stateAfter(Diff::MISSING, R::UNFIX, $x));
        $this->assertSame(R::NONE, R::afterScan(R::BLOCKED, Diff::BACK, $x));
        $this->assertSame(R::NONE, R::afterScan(R::FIXED, Diff::BACK, $x));
        $this->assertSame(R::BLOCKED, R::afterScan(R::BLOCKED, Diff::BACK), 'other kinds keep their block');
    }

    public function test_the_htaccess_folder_rule_and_folder_lists(): void
    {
        $this->assertSame('RewriteRule ^\\.git(/|$) - [F,L]', BlockRules::rule('.git/'));
        $this->assertSame('RewriteRule ^\\.env$ - [F,L]', BlockRules::rule('.env'));
        $this->assertNull(BlockRules::rule('../x/'));
        $this->assertNull(BlockRules::rule(BlockRules::NO_INDEXES), 'the token is not a path');
        $s = BlockRules::section([BlockRules::NO_INDEXES, '.git/', 'backup.zip']);
        $this->assertStringContainsString("Options -Indexes\n<IfModule mod_rewrite.c>", $s);
        $this->assertSame([BlockRules::NO_INDEXES, '.git/', 'backup.zip'], BlockRules::paths($s));
        $only = BlockRules::section([BlockRules::NO_INDEXES]);
        $this->assertStringNotContainsString('RewriteEngine', $only);
        $this->assertSame([BlockRules::NO_INDEXES], BlockRules::paths($only));
    }
}
