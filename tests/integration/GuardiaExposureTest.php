<?php
declare(strict_types=1);

namespace Tests\Integration;

use DracoInsomnis\Firewall\Versions;
use DracoInsomnis\Firewall\Waf;
use DracoInsomnis\Guardia\Block;
use DracoInsomnis\Guardia\BlockRules;
use DracoInsomnis\Guardia\Diff;
use DracoInsomnis\Guardia\Exposure;
use DracoInsomnis\Guardia\ExposureCheck;
use DracoInsomnis\Guardia\ExposureFix;
use DracoInsomnis\Guardia\Quarantine;
use DracoInsomnis\Guardia\Remediation;
use DracoInsomnis\Guardia\Scanner;
use DracoInsomnis\Guardia\Store;

/**
 * What the site shows to the web, and «Fix» (docs/adr/0005). The web server is played by the test
 * (pre_http_request): it answers from the real .htaccess Guardia writes and the real settings, the way
 * Apache and WordPress would, so every fix is written, asked again and undone for real. A real Apache
 * run is in the release checks.
 */
final class GuardiaExposureTest extends TestCase
{
    /** @var array<string, bool> what this fake server exposes before any fix */
    private array $exposed = [];
    /** @var list<string> */
    private array $asked = [];
    private string $htaccess = '';
    private ?string $htaccessBefore = null;
    private string $copy = '';
    /** A cache in front of the site: settings make no difference to what it answers. */
    private bool $cached = false;

    protected function setUp(): void
    {
        parent::setUp();
        Store::ensure();
        Store::reset();
        $this->htaccess = Block::htaccess();
        $this->htaccessBefore = is_file($this->htaccess) ? (string) file_get_contents($this->htaccess) : null;
        $this->copy = ABSPATH . 'db.sql';
        file_put_contents($this->copy, "-- MySQL dump 10.13\nCREATE TABLE `wp_users` (id int);\n");
        $this->exposed = ['env' => true, 'git' => true, 'copy' => true, 'listing' => true, 'author' => true, 'rest' => false, 'generator' => true, 'readme' => true];
        $this->asked = [];
        update_option(Waf::OPTION_HIDE_USERS, 'no');
        update_option(Versions::OPTION, 'no');
        add_filter('pre_http_request', [$this, 'server'], 10, 3);
    }

    protected function tearDown(): void
    {
        if ($this->htaccessBefore === null) {
            @unlink($this->htaccess);
        } else {
            file_put_contents($this->htaccess, $this->htaccessBefore);
        }
        @unlink($this->copy);
        parent::tearDown();
    }

    /**
     * @param false|array<string, mixed>|\WP_Error $pre
     * @return false|array<string, mixed>
     */
    public function server($pre, array $args, string $url)
    {
        if ($pre !== false) {
            return $pre;
        }
        $this->asked[] = $url;
        $answer = static fn (int $code, string $body, array $headers = []): array => ['headers' => $headers, 'body' => $body, 'response' => ['code' => $code, 'message' => ''], 'cookies' => [], 'filename' => null];
        $path = (string) wp_parse_url($url, PHP_URL_PATH);
        $query = (string) wp_parse_url($url, PHP_URL_QUERY);
        $rel = ltrim((string) substr($path, strlen((string) wp_parse_url(site_url('/'), PHP_URL_PATH))), '/');
        $rules = is_file($this->htaccess) ? BlockRules::paths((string) file_get_contents($this->htaccess)) : [];
        $denied = static function (string $rel) use ($rules): bool {
            foreach ($rules as $r) {
                if ($r === $rel || (str_ends_with($r, '/') && str_starts_with($rel, $r)) || ($r === BlockRules::NO_READMES && preg_match(BlockRules::READMES_PATTERN, $rel) === 1)) {
                    return true;
                }
            }

            return false;
        };
        $notFound = "<!DOCTYPE html><html><head><title>Not found</title></head><body>Nothing</body></html>";
        $hideUsers = get_option(Waf::OPTION_ENABLED, 'no') === 'yes' && get_option(Waf::OPTION_HIDE_USERS, 'yes') === 'yes';
        if (str_contains($query, 'author=1')) {
            return $this->exposed['author'] && !$hideUsers ? $answer(301, '', ['location' => home_url('/author/admin/')]) : $answer(200, '<html>home</html>');
        }
        if ($denied($rel)) {
            return $answer(403, '<html><title>Forbidden</title></html>');
        }
        if ($rel === '.env') {
            return $this->exposed['env'] ? $answer(200, "APP_KEY=x\nDB_PASSWORD=y\n") : $answer(404, $notFound);
        }
        if ($rel === '.git/HEAD') {
            return $this->exposed['git'] ? $answer(200, "ref: refs/heads/main\n") : $answer(404, $notFound);
        }
        if (preg_match(BlockRules::READMES_PATTERN, $rel) === 1) {
            return $this->exposed['readme'] ? $answer(200, "=== Draco Insomnis ===\nStable tag: 0.4.7\n") : $answer(404, $notFound);
        }
        if ($rel === 'db.sql') {
            return $this->exposed['copy'] && is_file($this->copy) ? $answer(200, (string) file_get_contents($this->copy)) : $answer(404, $notFound);
        }
        if (str_ends_with($rel, '/') && str_contains($rel, 'uploads')) {
            return $this->exposed['listing'] && !in_array(BlockRules::NO_INDEXES, $rules, true) ? $answer(200, '<html><head><title>Index of /' . $rel . '</title></head>') : $answer(403, '<html>Forbidden</html>');
        }
        if (str_contains($path, 'wp-json/wp/v2/users') || str_contains($query, 'rest_route')) {
            return $this->exposed['rest'] ? $answer(200, '[{"id":1,"slug":"admin"}]') : $answer(401, '{"code":"rest_forbidden"}');
        }
        if ($rel === '' || $rel === 'index.php') {
            $gen = $this->exposed['generator'] && ($this->cached || get_option(Versions::OPTION, 'no') !== 'yes') ? '<meta name="generator" content="WordPress 7.1.5" />' : '';

            return $answer(200, '<!DOCTYPE html><html><head>' . $gen . '</head><body>home</body></html>');
        }

        return $answer(404, $notFound);
    }

    private function item(string $key): int
    {
        return Store::idOf(Diff::EXPOSURE . '|' . $key);
    }

    private function admin(): int
    {
        $u = $this->user('administrator');
        wp_set_current_user($u->ID);

        return (int) $u->ID;
    }

    public function test_the_scan_finds_what_is_exposed_and_nothing_else(): void
    {
        $last = Scanner::run();
        $this->assertArrayNotHasKey(Diff::EXPOSURE, (array) $last['partial']);
        foreach (['.env' => Exposure::ENV, '.git/' => Exposure::GIT, 'db.sql' => Exposure::BACKUP, '?author=1' => Exposure::USERS, 'generator' => Exposure::VERSION] as $key => $check) {
            $item = Store::item($this->item($key));
            $this->assertNotNull($item, $key);
            $this->assertSame($check, Exposure::checkOf((string) $item['fingerprint']), $key);
        }
        $this->assertSame(0, $this->item('wp-json/wp/v2/users'), 'the users route answers 401: not exposed');
        $this->assertSame(0, $this->item('readme.html'), 'a «not found» page is not readme.html');
        $up = wp_upload_dir(null, false);
        $this->assertGreaterThan(0, $this->item(ltrim(substr(wp_normalize_path((string) $up['basedir']), strlen(untrailingslashit(wp_normalize_path(ABSPATH)))), '/') . '/'));
        foreach (array_filter($this->asked, static fn (string $u): bool => str_contains($u, 'draco_check=')) as $url) {
            $this->assertStringStartsWith(untrailingslashit(home_url()), preg_replace('#/wp/?$#', '', $url) ?? $url, 'only the site itself is asked');
        }
    }

    public function test_a_plugin_readme_is_blocked_with_one_rule_for_all_of_them(): void
    {
        $key = ExposureCheck::ownReadme();
        $this->assertMatchesRegularExpression(BlockRules::READMES_PATTERN, $key, "Draco's own readme.txt stands for every plugin's");
        Scanner::run();
        $id = $this->item($key);
        $this->assertGreaterThan(0, $id);
        $this->assertSame(Exposure::README, Exposure::checkOf((string) Store::item($id)['fingerprint']));
        $uid = $this->admin();
        $this->assertSame(ExposureFix::OK, ExposureFix::run($id, Remediation::BLOCK, $uid));
        $htaccess = (string) file_get_contents($this->htaccess);
        $this->assertStringContainsString(BlockRules::READMES_RULE, $htaccess);
        $this->assertStringNotContainsString(preg_replace('/([.+])/', '\\\\$1', $key), $htaccess, 'not an exact-path rule');
        $this->assertSame(BlockRules::NO_READMES, (string) Store::item($id)['block_path']);
        Scanner::run();
        $this->assertSame(Remediation::BLOCKED, (string) Store::item($id)['remediation']);

        $this->assertSame(ExposureFix::OK, ExposureFix::run($id, Remediation::UNBLOCK, $uid));
        $this->assertStringNotContainsString(BlockRules::READMES_RULE, is_file($this->htaccess) ? (string) file_get_contents($this->htaccess) : '');
    }

    public function test_the_firewall_knows_its_own_checks(): void
    {
        $_SERVER['HTTP_X_DRACO_CHECK'] = ExposureCheck::token(time());
        $this->assertTrue(ExposureCheck::fromScan());
        $_SERVER['HTTP_X_DRACO_CHECK'] = ExposureCheck::token(time() - 120);
        $this->assertFalse(ExposureCheck::fromScan(), 'older than a minute');
        $_SERVER['HTTP_X_DRACO_CHECK'] = time() . '.forged';
        $this->assertFalse(ExposureCheck::fromScan());
        unset($_SERVER['HTTP_X_DRACO_CHECK']);
        $this->assertFalse(ExposureCheck::fromScan());
    }

    public function test_blocking_the_env_and_git_and_no_folder_lists_are_checked_and_undone(): void
    {
        Scanner::run();
        $uid = $this->admin();
        $this->assertSame(ExposureFix::OK, ExposureFix::run($this->item('.env'), Remediation::BLOCK, $uid));
        $this->assertSame(ExposureFix::OK, ExposureFix::run($this->item('.git/'), Remediation::BLOCK, $uid));
        $up = wp_upload_dir(null, false);
        $listing = ltrim(substr(wp_normalize_path((string) $up['basedir']), strlen(untrailingslashit(wp_normalize_path(ABSPATH)))), '/') . '/';
        $this->assertSame(ExposureFix::OK, ExposureFix::run($this->item($listing), Remediation::FIX, $uid));
        $rules = BlockRules::paths((string) file_get_contents($this->htaccess));
        $this->assertContains('.env', $rules);
        $this->assertContains('.git/', $rules);
        $this->assertContains(BlockRules::NO_INDEXES, $rules);

        $last = Scanner::run();
        $this->assertSame(Remediation::BLOCKED, (string) Store::item($this->item('.env'))['remediation'], 'blocked: not «gone», still blocked');
        $this->assertSame(Remediation::BLOCKED, (string) Store::item($this->item('.git/'))['remediation']);
        $this->assertSame(Remediation::FIXED, (string) Store::item($this->item($listing))['remediation']);
        global $wpdb;
        $gone = (int) $wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM {$wpdb->prefix}draco_guardia_observations WHERE event = 'gone' AND item_id IN (%d, %d, %d)", $this->item('.env'), $this->item('.git/'), $this->item($listing)));
        $this->assertSame(0, $gone);
        $this->assertSame(0, (int) ($last['events'][Diff::BACK] ?? 0));

        $this->assertSame(ExposureFix::OK, ExposureFix::run($this->item('.env'), Remediation::UNBLOCK, $uid));
        $this->assertSame(ExposureFix::OK, ExposureFix::run($this->item($listing), Remediation::UNFIX, $uid));
        $rules = BlockRules::paths((string) file_get_contents($this->htaccess));
        $this->assertSame(['.git/'], $rules, 'only what is still blocked');
        Scanner::run();
        $back = static fn (int $id): int => (int) $wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM {$wpdb->prefix}draco_guardia_observations WHERE event = 'back' AND item_id = %d", $id));
        $this->assertSame(0, $back($this->item('.env')) + $back($this->item($listing)), 'undone by the administrator: not a reappearance');

        // Someone takes Guardia's section out by hand: the .git folder is readable again, a reappearance.
        file_put_contents($this->htaccess, BlockRules::strip((string) file_get_contents($this->htaccess)));
        Scanner::run();
        $this->assertSame(1, $back($this->item('.git/')));
        $this->assertSame(Remediation::NONE, (string) Store::item($this->item('.git/'))['remediation'], 'it can be fixed again');
    }

    public function test_settings_fixes_and_their_undo(): void
    {
        update_option(Waf::OPTION_ENABLED, 'no');
        Scanner::run();
        $uid = $this->admin();
        $this->assertSame(ExposureFix::OK, ExposureFix::run($this->item('?author=1'), Remediation::FIX, $uid));
        $this->assertSame('yes', get_option(Waf::OPTION_ENABLED));
        $this->assertSame('yes', get_option(Waf::OPTION_HIDE_USERS));
        $this->assertSame('log', get_option(Waf::OPTION_MODE, 'log'), 'the firewall comes on in log-only mode');
        $this->assertSame(ExposureFix::OK, ExposureFix::run($this->item('generator'), Remediation::FIX, $uid));
        $this->assertSame('yes', get_option(Versions::OPTION));

        $this->assertSame(ExposureFix::OK, ExposureFix::run($this->item('?author=1'), Remediation::UNFIX, $uid));
        $this->assertSame('no', get_option(Waf::OPTION_ENABLED), 'the previous values come back');
        $this->assertSame('no', get_option(Waf::OPTION_HIDE_USERS));
        $this->assertSame(Remediation::NONE, (string) Store::item($this->item('?author=1'))['remediation']);
    }

    public function test_a_fix_that_does_not_work_is_put_back(): void
    {
        Scanner::run();
        $uid = $this->admin();
        // A cache answers the home page with the generator tag whatever the setting says.
        $this->cached = true;
        $this->assertSame(ExposureFix::STILL, ExposureFix::run($this->item('generator'), Remediation::FIX, $uid));
        $this->cached = false;
        $this->assertSame('no', get_option(Versions::OPTION), 'put back as it was');
        $this->assertSame(Remediation::NONE, (string) Store::item($this->item('generator'))['remediation']);

        // A server that ignores .htaccess: the rule is undone.
        $before = is_file($this->htaccess) ? (string) file_get_contents($this->htaccess) : '';
        $this->exposed['env'] = true;
        add_filter('pre_http_request', static function ($pre, $args, $url) {
            return str_contains((string) $url, '/.env') ? ['headers' => [], 'body' => "APP_KEY=x\nDB_PASSWORD=y\n", 'response' => ['code' => 200, 'message' => ''], 'cookies' => [], 'filename' => null] : $pre;
        }, 5, 3);
        $this->assertSame(Block::NOT_EFFECTIVE, ExposureFix::run($this->item('.env'), Remediation::BLOCK, $uid));
        $this->assertSame($before, is_file($this->htaccess) ? (string) file_get_contents($this->htaccess) : '');
    }

    public function test_a_copy_can_leave_the_web_folder(): void
    {
        Scanner::run();
        $uid = $this->admin();
        $this->assertSame([Remediation::BLOCK, Remediation::QUARANTINE], Remediation::allowed(Diff::EXPOSURE, (string) Store::item($this->item('db.sql'))['fingerprint'], Diff::PRESENT, Remediation::NONE));
        $this->assertSame(Quarantine::OK, Quarantine::put($this->item('db.sql'), $uid));
        $this->assertFileDoesNotExist($this->copy);
        $last = Scanner::run();
        $this->assertSame(0, (int) ($last['events'][Diff::GONE] ?? 0));
    }
}
