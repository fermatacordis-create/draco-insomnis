<?php

declare(strict_types=1);

namespace DracoInsomnis\Laravel\Tests\Feature;

use DracoInsomnis\Laravel\Tests\TestCase;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\Route;

/** Uploads through ClamAV (docs/adr/0008), against the stand-in clamd of tests/fixtures. */
final class ClamTest extends TestCase
{
    /** @var resource|null */
    private $proc = null;

    protected function defineRoutes($router): void
    {
        parent::defineRoutes($router);
        Route::middleware('web')->post('/upload', fn () => 'app got ' . count(request()->allFiles()));
    }

    protected function setUp(): void
    {
        parent::setUp();
        $this->proc = proc_open([PHP_BINARY, dirname(__DIR__, 4) . '/tests/fixtures/fake-clamd.php', '20'], [1 => ['pipe', 'w']], $pipes);
        $port = (int) substr(trim((string) fgets($pipes[1])), 5);
        config(['draco.clam_socket' => '127.0.0.1:' . $port]);
    }

    protected function tearDown(): void
    {
        if (is_resource($this->proc)) {
            proc_terminate($this->proc);
            proc_close($this->proc);
        }
        parent::tearDown();
    }

    private function shell(): UploadedFile
    {
        return UploadedFile::fake()->createWithContent('x.php', '<?php /* DRACO_TEST_WEB_SHELL_MARKER */');
    }

    public function test_off_by_default(): void
    {
        $this->post('/upload', ['f' => $this->shell()])->assertOk()->assertSee('app got 1');
        $this->assertSame([], $this->events());
    }

    public function test_log_writes_it_down_and_lets_it_through(): void
    {
        config(['draco.clam_mode' => 'log']);
        $this->post('/upload', ['f' => $this->shell()])->assertOk();
        $e = $this->events();
        $this->assertCount(1, $e);
        $this->assertSame(['clam:upload', 'doubtful', 'clam_Draco.Test.WebShell'], [$e[0]->endpoint, $e[0]->verdict, $e[0]->reasons]);
    }

    public function test_block_refuses_before_the_app_runs(): void
    {
        config(['draco.clam_mode' => 'block']);
        $this->post('/upload', ['docs' => [UploadedFile::fake()->createWithContent('a.txt', 'fine'), $this->shell()]])
            ->assertForbidden()->assertDontSee('app got')->assertSee('antivirus');
        $this->assertSame('bot', $this->events()[0]->verdict);
        $this->post('/upload', ['f' => UploadedFile::fake()->createWithContent('a.txt', 'fine')])->assertOk()->assertSee('app got 1');
    }

    public function test_users_with_the_bypass_ability_are_still_scanned(): void
    {
        config(['draco.clam_mode' => 'block']);
        $this->withSessionCookie()->actingAs($this->user(true))->post('/upload', ['f' => $this->shell()])->assertForbidden();
    }

    public function test_a_clamd_that_does_not_answer_lets_uploads_through(): void
    {
        config(['draco.clam_mode' => 'block', 'draco.clam_socket' => '127.0.0.1:1']);
        $this->post('/upload', ['f' => $this->shell()])->assertOk();
        $this->post('/upload', ['f' => $this->shell()])->assertOk();
        $e = $this->events();
        $this->assertCount(1, $e, 'written down once an hour');
        $this->assertSame('clam:error', $e[0]->endpoint);
    }
}
