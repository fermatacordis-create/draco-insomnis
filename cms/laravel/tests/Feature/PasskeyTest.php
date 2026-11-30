<?php

declare(strict_types=1);

namespace DracoInsomnis\Laravel\Tests\Feature;

use DracoInsomnis\Core\WebAuthn;
use DracoInsomnis\Laravel\Http\Middleware\RequirePasskey;
use DracoInsomnis\Laravel\Passkeys\PasskeyStore;
use DracoInsomnis\Laravel\Tests\TestCase;
use Illuminate\Auth\Events\Login;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Foundation\Auth\User;
use Illuminate\Support\Facades\Blade;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Tests\Unit\FakeAuthenticator;

require_once __DIR__ . '/../../../../tests/unit/FakeAuthenticator.php';

/** Passkeys for Laravel (docs/adr/0009): add one, log in without a password, the second step, the list. */
final class PasskeyTest extends TestCase
{
    private const ORIGIN = 'http://localhost';
    private const RP = 'localhost';

    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $app['config']->set('app.url', self::ORIGIN);
        $app['config']->set('draco.passkeys.enabled', true);
        $app['config']->set('auth.providers.users.model', User::class);
    }

    protected function defineRoutes($router): void
    {
        parent::defineRoutes($router);
        Route::middleware(['web', 'auth', 'draco.passkey'])->get('/account', fn () => 'account page');
        Route::middleware(['web', 'auth', 'draco.passkey:60'])->get('/danger', fn () => 'danger page');
        Route::middleware('web')->get('/login-page', fn () => Blade::render('<button data-draco-passkey="login">x</button>@dracoPasskeys'));
    }

    protected function setUp(): void
    {
        parent::setUp();
        if (!Schema::hasTable('users')) {
            Schema::create('users', function (Blueprint $t) {
                $t->id();
                $t->string('name');
                $t->string('email');
                $t->string('password');
                $t->rememberToken();
                $t->timestamps();
            });
        }
    }

    private function account(string $email = 'ana@example.org'): User
    {
        $u = new User();
        $u->forceFill(['name' => 'Ana', 'email' => $email, 'password' => Hash::make('secret-pass-1')])->save();

        return $u;
    }

    /** @return array{0: User, 1: FakeAuthenticator} */
    private function withPasskey(int $flags = 0x05): array
    {
        $user = $this->account();
        $a = new FakeAuthenticator();
        $opts = $this->actingAs($user)->getJson('/draco/passkeys/register/options')->assertOk()->json();
        [$client, $att] = $a->create($opts['challenge'], self::ORIGIN, self::RP, $flags);
        $this->actingAs($user)->withSession(['draco.passkey.register' => [$opts['challenge'], time()]])
            ->postJson('/draco/passkeys/register', ['name' => 'My phone', 'id' => $a->idB64(), 'clientDataJSON' => WebAuthn::b64u($client), 'attestationObject' => WebAuthn::b64u($att)])
            ->assertCreated();
        $a->handle = PasskeyStore::handle($user->getAuthIdentifier());

        return [$user, $a];
    }

    private function answer(FakeAuthenticator $a, string $challenge, int $flags = 0x05, ?string $handle = null): array
    {
        [$client, $auth, $sig] = $a->get($challenge, self::ORIGIN, self::RP, $flags);

        return ['id' => $a->idB64(), 'clientDataJSON' => WebAuthn::b64u($client), 'authenticatorData' => WebAuthn::b64u($auth), 'signature' => WebAuthn::b64u($sig), 'userHandle' => $handle ?? (string) $a->handle];
    }

    public function test_add_a_passkey(): void
    {
        [$user] = $this->withPasskey();
        $row = DB::table('draco_passkeys')->first();
        $this->assertSame('My phone', $row->name);
        $this->assertSame((string) $user->getAuthIdentifier(), (string) $row->user_id);
        $this->assertSame(64, strlen($row->credential_hash));
        $this->assertNotSame((string) $user->getAuthIdentifier(), PasskeyStore::handle($user->getAuthIdentifier()), 'the handle is not the user ID');
        $list = $this->actingAs($user)->getJson('/draco/passkeys')->assertOk()->json('passkeys');
        $this->assertSame('My phone', $list[0]['name']);
        $this->assertSame('passkey:added', DB::table('draco_events')->orderByDesc('id')->value('endpoint'));
    }

    public function test_adding_refuses_a_stale_challenge_and_duplicates(): void
    {
        [$user, $a] = $this->withPasskey();
        $opts = $this->actingAs($user)->getJson('/draco/passkeys/register/options')->json();
        $this->assertSame([$a->idB64()], array_column($opts['excludeCredentials'], 'id'), 'the browser is told not to add the same one');
        [$client, $att] = $a->create($opts['challenge'], self::ORIGIN, self::RP);
        $body = ['id' => $a->idB64(), 'clientDataJSON' => WebAuthn::b64u($client), 'attestationObject' => WebAuthn::b64u($att)];
        $this->actingAs($user)->withSession(['draco.passkey.register' => [$opts['challenge'], time() - 400]])->postJson('/draco/passkeys/register', $body)->assertStatus(422)->assertJson(['error' => 'expired']);
        $this->actingAs($user)->withSession(['draco.passkey.register' => [$opts['challenge'], time()]])->postJson('/draco/passkeys/register', $body)->assertStatus(422)->assertJson(['error' => 'duplicate']);
        $this->app['auth']->forgetGuards();
        $this->getJson('/draco/passkeys/register/options')->assertUnauthorized();
    }

    public function test_log_in_without_a_password(): void
    {
        [$user, $a] = $this->withPasskey();
        $this->app['auth']->forgetGuards();
        Event::fake([Login::class]);
        $opts = $this->getJson('/draco/passkeys/login/options')->assertOk()->json();
        $this->assertSame([], $opts['allowCredentials']);
        $this->assertSame('required', $opts['userVerification']);
        $res = $this->withSession(['draco.passkey.login' => [$opts['challenge'], time()]])->postJson('/draco/passkeys/login', $this->answer($a, $opts['challenge']));
        $res->assertOk()->assertJson(['ok' => true, 'redirect' => 'http://localhost']);
        $this->assertAuthenticatedAs($user);
        Event::assertDispatched(Login::class);
        $this->assertNotNull(DB::table('draco_passkeys')->value('last_used_at'));
        $this->assertGreaterThan(0, (int) session(RequirePasskey::SESSION), 'logging in with a passkey counts as confirmed');
    }

    public function test_log_in_without_a_password_refusals(): void
    {
        [, $a] = $this->withPasskey();
        $other = $this->account('bob@example.org');
        $this->app['auth']->forgetGuards();
        $ch = WebAuthn::challenge();
        $s = ['draco.passkey.login' => [$ch, time()]];
        $this->withSession($s)->postJson('/draco/passkeys/login', $this->answer($a, $ch, 0x01))->assertStatus(422)->assertJson(['error' => 'not_verified']);
        $this->withSession($s)->postJson('/draco/passkeys/login', $this->answer($a, $ch, 0x05, PasskeyStore::handle($other->getAuthIdentifier())))->assertStatus(422)->assertJson(['error' => 'not_found']);
        $this->postJson('/draco/passkeys/login', $this->answer($a, $ch))->assertStatus(422);
        $this->assertGuest();
        $this->app['config']->set('draco.passkeys.login', false);
        $this->getJson('/draco/passkeys/login/options')->assertNotFound();
    }

    public function test_too_many_failures_are_stopped(): void
    {
        [, $a] = $this->withPasskey();
        $this->app['auth']->forgetGuards();
        $ch = WebAuthn::challenge();
        for ($i = 0; $i < 8; $i++) {
            $this->postJson('/draco/passkeys/login', $this->answer($a, $ch))->assertStatus(422);
        }
        $this->withSession(['draco.passkey.login' => [$ch, time()]])->postJson('/draco/passkeys/login', $this->answer($a, $ch))->assertStatus(429);
    }

    public function test_the_second_step_middleware(): void
    {
        [$user, $a] = $this->withPasskey();
        $this->flushSession();
        $this->actingAs($user)->get('/account')->assertRedirect('http://localhost/draco/passkeys/confirm');
        $this->actingAs($user)->get('/draco/passkeys/confirm')->assertOk()->assertSee('data-draco-passkey="confirm"', false)->assertSee('window.DracoPasskeys', false);
        $opts = $this->actingAs($user)->getJson('/draco/passkeys/confirm/options')->json();
        $this->assertSame([$a->idB64()], array_column($opts['allowCredentials'], 'id'));
        $this->actingAs($user)->withSession(['draco.passkey.confirm' => [$opts['challenge'], time()], 'url.intended' => 'http://localhost/account'])
            ->postJson('/draco/passkeys/confirm', $this->answer($a, $opts['challenge']))->assertOk()->assertJson(['redirect' => 'http://localhost/account']);
        $this->actingAs($user)->get('/account')->assertOk()->assertSee('account page');
        // A fresh check for something sensitive: confirmed two minutes ago is too old for 'draco.passkey:60'.
        $this->actingAs($user)->withSession([RequirePasskey::SESSION => time() - 120])->get('/danger')->assertRedirect();
        $this->actingAs($user)->getJson('/account', ['Accept' => 'application/json'])->assertOk();
        $nobody = $this->account('carla@example.org');
        $this->flushSession();
        $this->actingAs($nobody)->get('/account')->assertOk(); // without a passkey the page opens
    }

    public function test_rename_and_remove_with_the_password(): void
    {
        [$user] = $this->withPasskey();
        $id = (int) DB::table('draco_passkeys')->value('id');
        $this->actingAs($user)->patchJson('/draco/passkeys/' . $id, ['name' => ' <b>Work  laptop</b> '])->assertOk();
        $this->assertSame('Work laptop', DB::table('draco_passkeys')->value('name'));
        $this->actingAs($user)->deleteJson('/draco/passkeys/' . $id, ['password' => 'wrong'])->assertStatus(422)->assertJson(['error' => 'bad_password']);
        $this->assertSame(1, DB::table('draco_passkeys')->count());
        $this->actingAs($user)->deleteJson('/draco/passkeys/' . $id, ['password' => 'secret-pass-1'])->assertOk();
        $this->assertSame(0, DB::table('draco_passkeys')->count());
        $other = $this->account('dan@example.org');
        $this->actingAs($other)->patchJson('/draco/passkeys/' . $id, ['name' => 'x'])->assertNotFound();
    }

    public function test_the_script_points_at_the_routes(): void
    {
        $html = $this->get('/login-page')->assertOk()->getContent();
        $this->assertStringContainsString('data-base="http://localhost/draco/passkeys"', (string) $html);
        $this->assertStringContainsString('navigator.credentials.get', (string) $html);
    }
}
