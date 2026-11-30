<?php

declare(strict_types=1);

namespace DracoInsomnis\Laravel\Tests\Feature;

use DracoInsomnis\Laravel\Tests\TestCase;

/** Passkeys are off unless switched on (docs/adr/0009): no routes, and 'draco.passkey' lets everyone through. */
final class PasskeyOffTest extends TestCase
{
    public function test_off_by_default(): void
    {
        $shipped = require __DIR__ . '/../../config/draco.php';
        $this->assertFalse($shipped['passkeys']['enabled']);
        $this->getJson('/draco/passkeys/login/options')->assertNotFound();
        $this->getJson('/draco/passkeys/register/options')->assertNotFound();
        $this->assertTrue($this->app['router']->getMiddleware()['draco.passkey'] === \DracoInsomnis\Laravel\Http\Middleware\RequirePasskey::class);
    }
}
