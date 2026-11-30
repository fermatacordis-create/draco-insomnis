<?php

declare(strict_types=1);

namespace DracoInsomnis\Laravel;

use DracoInsomnis\Core\Passwords;
use DracoInsomnis\Laravel\Console\BlockCommand;
use DracoInsomnis\Laravel\Console\CleanupCommand;
use DracoInsomnis\Laravel\Console\EvidenceCommand;
use DracoInsomnis\Laravel\Console\ReviewsCommand;
use DracoInsomnis\Laravel\Console\StatusCommand;
use DracoInsomnis\Laravel\Console\TestCommand;
use DracoInsomnis\Laravel\Http\Controllers\PasskeyController;
use DracoInsomnis\Laravel\Http\Middleware\Firewall;
use DracoInsomnis\Laravel\Http\Middleware\RequirePasskey;
use DracoInsomnis\Laravel\Http\Middleware\SignupShield;
use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Contracts\Http\Kernel;
use Illuminate\Routing\Router;
use Illuminate\Support\ServiceProvider;

/**
 * Draco Insomnis for Laravel. Ab insomni custodita dracone.
 *
 * - Firewall and pace limit: a global middleware for requests without a session, and the same
 *   middleware at the end of the configured groups for requests with one.
 * - Sign-up shield: the 'draco.signup' middleware on the registration route and @dracoFields in
 *   its form.
 * - Password rules: new Rules\DracoPassword() or 'draco_password' in validation.
 * - Artisan: draco:status, draco:evidence, draco:block, draco:reviews, draco:test, draco:cleanup (scheduled daily).
 */
final class DracoServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__ . '/../config/draco.php', 'draco');
    }

    public function boot(): void
    {
        $this->loadMigrationsFrom(__DIR__ . '/../database/migrations');
        $this->loadTranslationsFrom(__DIR__ . '/../lang', 'draco');
        $this->publishes([__DIR__ . '/../config/draco.php' => config_path('draco.php')], 'draco-config');

        // Through the HTTP kernel: it owns the middleware groups and copies them to the router, so
        // anything pushed to the router alone would be overwritten when the kernel syncs.
        $kernel = $this->app->make(Kernel::class);
        $kernel->prependMiddleware(Firewall::class);
        foreach ((array) config('draco.groups', []) as $group) {
            $kernel->appendMiddlewareToGroup((string) $group, Firewall::class . ':group');
        }
        $router = $this->app->make(Router::class);
        $router->aliasMiddleware('draco', Firewall::class);
        $router->aliasMiddleware('draco.signup', SignupShield::class);
        $router->aliasMiddleware('draco.passkey', RequirePasskey::class);
        $this->loadViewsFrom(__DIR__ . '/../resources/views', 'draco');
        $this->passkeyRoutes($router);

        $this->callAfterResolving('validator', static function ($validator): void {
            $validator->extend('draco_password', static function ($attribute, $value, $parameters, $v): bool {
                $problem = is_string($value) ? Passwords::problem(new LaravelHost(), $value) : '';
                if ($problem !== '') {
                    $v->setCustomMessages([$attribute . '.draco_password' => $problem]);
                }

                return $problem === '';
            });
        });

        $this->callAfterResolving('blade.compiler', static function ($blade): void {
            $blade->directive('dracoFields', static fn (): string => '<?php echo \\DracoInsomnis\\Laravel\\Guard::fields(); ?>');
            $blade->directive('dracoPasskeys', static fn (): string => '<?php echo \\DracoInsomnis\\Laravel\\DracoServiceProvider::passkeyScript(); ?>');
        });

        if ($this->app->runningInConsole()) {
            $this->commands([StatusCommand::class, EvidenceCommand::class, BlockCommand::class, CleanupCommand::class, ReviewsCommand::class, TestCommand::class]);
            $this->callAfterResolving(Schedule::class, static function (Schedule $schedule): void {
                $schedule->command('draco:cleanup')->daily();
            });
        }
    }

    /** The passkey routes (docs/adr/0009), only when config('draco.passkeys.enabled'). */
    private function passkeyRoutes(Router $router): void
    {
        if (!(bool) config('draco.passkeys.enabled')) {
            return;
        }
        $guard = (string) config('draco.passkeys.guard');
        $auth = 'auth' . ($guard !== '' ? ':' . $guard : '');
        $guest = 'guest' . ($guard !== '' ? ':' . $guard : '');
        $router->prefix(trim((string) config('draco.passkeys.prefix', 'draco/passkeys'), '/'))
            ->middleware((array) config('draco.passkeys.middleware', ['web']))
            ->name('draco.passkeys.')
            ->group(static function (Router $r) use ($auth, $guest): void {
                $r->get('register/options', [PasskeyController::class, 'registerOptions'])->middleware($auth)->name('register.options');
                $r->post('register', [PasskeyController::class, 'register'])->middleware($auth)->name('register');
                $r->get('login/options', [PasskeyController::class, 'loginOptions'])->middleware($guest)->name('login.options');
                $r->post('login', [PasskeyController::class, 'login'])->middleware($guest)->name('login');
                $r->get('confirm', [PasskeyController::class, 'confirmPage'])->middleware($auth)->name('confirm.page');
                $r->get('confirm/options', [PasskeyController::class, 'confirmOptions'])->middleware($auth)->name('confirm.options');
                $r->post('confirm', [PasskeyController::class, 'confirm'])->middleware($auth)->name('confirm');
                $r->get('/', [PasskeyController::class, 'index'])->middleware($auth)->name('index');
                $r->patch('{passkey}', [PasskeyController::class, 'rename'])->middleware($auth)->whereNumber('passkey')->name('rename');
                $r->delete('{passkey}', [PasskeyController::class, 'destroy'])->middleware($auth)->whereNumber('passkey')->name('destroy');
            });
    }

    /** @dracoPasskeys: the browser side, inline (no build step), pointed at the routes. */
    public static function passkeyScript(): string
    {
        static $js = null;
        $js ??= (string) file_get_contents(__DIR__ . '/../resources/js/draco-passkeys.js');
        $base = rtrim(url(trim((string) config('draco.passkeys.prefix', 'draco/passkeys'), '/')), '/');

        return '<script data-base="' . e($base) . '">' . $js . '</script>';
    }
}
