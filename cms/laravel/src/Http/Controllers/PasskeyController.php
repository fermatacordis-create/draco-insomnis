<?php

declare(strict_types=1);

namespace DracoInsomnis\Laravel\Http\Controllers;

use DracoInsomnis\Core\WebAuthn;
use DracoInsomnis\Laravel\Guard;
use DracoInsomnis\Laravel\Http\Middleware\RequirePasskey;
use DracoInsomnis\Laravel\LaravelHost;
use DracoInsomnis\Laravel\Passkeys\PasskeyStore;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\RateLimiter;

/**
 * Passkeys for Laravel (docs/adr/0009): a small JSON API the script (@dracoPasskeys) talks to, and the
 * confirm page the 'draco.passkey' middleware sends people to. Challenges are kept in the session for
 * one use. Failures count per address: 8 in 5 minutes, then 15 minutes of 429.
 */
final class PasskeyController
{
    private const FAILS = 8;
    private const BLOCK = 900;

    private function guard(): \Illuminate\Contracts\Auth\StatefulGuard
    {
        /** @var \Illuminate\Contracts\Auth\StatefulGuard $g */
        $g = Auth::guard(config('draco.passkeys.guard'));

        return $g;
    }

    private function user(): Authenticatable
    {
        $u = $this->guard()->user();
        abort_if($u === null, 401);

        return $u;
    }

    /** The visitor's address, as the firewall sees it (the trusted proxy setting applies). */
    private function ip(Request $request): string
    {
        return LaravelHost::request($request)->via(Guard::host());
    }

    private function limitKey(Request $request): string
    {
        return 'draco-passkey:' . $this->ip($request);
    }

    private function record(Request $request, string $endpoint, string $verdict, string $reason, array $fields = []): void
    {
        Guard::host()->events()->log($this->ip($request), (string) $request->server('REMOTE_ADDR'), $endpoint, ['score' => 0, 'verdict' => $verdict, 'reasons' => [$reason]], substr((string) $request->userAgent(), 0, 255), $fields);
    }

    private function fail(Request $request, string $why, int $status = 422): JsonResponse
    {
        RateLimiter::hit($this->limitKey($request), self::BLOCK);
        $this->record($request, 'passkey:refused', 'doubtful', 'passkey_' . $why);

        return new JsonResponse(['error' => $why, 'message' => __('draco::messages.passkey_failed')], $status);
    }

    private function limited(Request $request): ?JsonResponse
    {
        return RateLimiter::tooManyAttempts($this->limitKey($request), self::FAILS)
            ? new JsonResponse(['error' => 'too_many', 'message' => __('draco::messages.too_many')], 429)
            : null;
    }

    /** @return array<string, string>|null the browser's answer as bytes */
    private function posted(Request $request, bool $create): ?array
    {
        $fields = $create ? ['clientDataJSON', 'attestationObject'] : ['clientDataJSON', 'authenticatorData', 'signature'];
        $out = ['id' => (string) $request->input('id', '')];
        if (WebAuthn::unb64u($out['id']) === null || $out['id'] === '') {
            return null;
        }
        foreach ($fields as $f) {
            $bytes = WebAuthn::unb64u((string) $request->input($f, ''));
            if ($bytes === null || $bytes === '') {
                return null;
            }
            $out[$f] = $bytes;
        }
        $out['userHandle'] = (string) $request->input('userHandle', '');

        return $out;
    }

    private function redirectTo(Request $request): string
    {
        return (string) $request->session()->pull('url.intended', url((string) config('draco.passkeys.redirect', '/')));
    }

    // Adding a passkey (logged in)

    public function registerOptions(Request $request): JsonResponse
    {
        $user = $this->user();
        $id = $user->getAuthIdentifier();
        $challenge = WebAuthn::challenge();
        $request->session()->put('draco.passkey.register', [$challenge, time()]);
        $name = (string) ($user->email ?? $user->name ?? $id);

        return new JsonResponse(PasskeyStore::webauthn(PasskeyStore::uvRequired())->creationOptions(
            $challenge,
            PasskeyStore::handle($id),
            $name,
            (string) ($user->name ?? $name),
            (string) (config('draco.passkeys.rp_name') ?: config('app.name', 'Laravel')),
            PasskeyStore::ids($id)
        ));
    }

    public function register(Request $request): JsonResponse
    {
        $user = $this->user();
        if (($limited = $this->limited($request)) !== null) {
            return $limited;
        }
        $challenge = $this->challenge($request, 'register');
        $got = $this->posted($request, true);
        if ($challenge === '' || $got === null) {
            return $this->fail($request, $challenge === '' ? 'expired' : 'bad_data');
        }
        $reg = PasskeyStore::webauthn(PasskeyStore::uvRequired())->register($got['clientDataJSON'], $got['attestationObject'], $challenge);
        if ($reg['result'] !== WebAuthn::OK) {
            return $this->fail($request, $reg['result']);
        }
        $added = PasskeyStore::add($user->getAuthIdentifier(), $reg, (string) $request->input('name', ''));
        if ($added !== 'ok') {
            return new JsonResponse(['error' => $added, 'message' => __('draco::messages.passkey_' . $added)], 422);
        }
        $this->record($request, 'passkey:added', 'human', 'passkey', ['user_id' => $user->getAuthIdentifier()]);
        $request->session()->put(RequirePasskey::SESSION, time());

        return new JsonResponse(['ok' => true, 'id' => $reg['id']], 201);
    }

    // Logging in without a password (guest)

    public function loginOptions(Request $request): JsonResponse
    {
        abort_unless((bool) config('draco.passkeys.login', true), 404);
        $challenge = WebAuthn::challenge();
        $request->session()->put('draco.passkey.login', [$challenge, time()]);

        return new JsonResponse(PasskeyStore::webauthn(true)->requestOptions($challenge, []));
    }

    public function login(Request $request): JsonResponse
    {
        abort_unless((bool) config('draco.passkeys.login', true), 404);
        if (($limited = $this->limited($request)) !== null) {
            return $limited;
        }
        $challenge = $this->challenge($request, 'login');
        $got = $this->posted($request, false);
        $userId = $got !== null ? PasskeyStore::userByHandle($got['userHandle']) : null;
        $row = $got !== null ? PasskeyStore::find($got['id']) : null;
        if ($challenge === '' || $got === null || $row === null || $userId === null || (string) $row->user_id !== (string) $userId) {
            return $this->fail($request, 'not_found');
        }
        $r = PasskeyStore::webauthn(true)->assert($got['clientDataJSON'], $got['authenticatorData'], $got['signature'], $challenge, (string) $row->public_key, (int) $row->sign_count);
        if ($r['result'] !== WebAuthn::OK) {
            return $this->fail($request, $r['result']);
        }
        $provider = $this->guard()->getProvider();
        $user = $provider->retrieveById($userId);
        if ($user === null) {
            return $this->fail($request, 'not_found');
        }
        PasskeyStore::used($row, $r['count'], $r['bs']);
        $this->record($request, 'passkey:login', 'human', 'passkey', ['user_id' => $userId]);
        // Laravel's own login: the Login event fires, the session ID changes, «remember me» works.
        $this->guard()->login($user, (bool) $request->boolean('remember'));
        $request->session()->regenerate();
        $request->session()->put(RequirePasskey::SESSION, time());
        RateLimiter::clear($this->limitKey($request));

        return new JsonResponse(['ok' => true, 'redirect' => $this->redirectTo($request)]);
    }

    // Confirming with a passkey (logged in): the second step, or a fresh check

    public function confirmPage(): Response
    {
        $this->user();

        return new Response(view('draco::passkeys.confirm')->render());
    }

    public function confirmOptions(Request $request): JsonResponse
    {
        $user = $this->user();
        $challenge = WebAuthn::challenge();
        $request->session()->put('draco.passkey.confirm', [$challenge, time()]);

        return new JsonResponse(PasskeyStore::webauthn(PasskeyStore::uvRequired())->requestOptions($challenge, PasskeyStore::ids($user->getAuthIdentifier())));
    }

    public function confirm(Request $request): JsonResponse
    {
        $user = $this->user();
        if (($limited = $this->limited($request)) !== null) {
            return $limited;
        }
        $challenge = $this->challenge($request, 'confirm');
        $got = $this->posted($request, false);
        $row = $got !== null ? PasskeyStore::find($got['id']) : null;
        if ($challenge === '' || $row === null || $got === null || (string) $row->user_id !== (string) $user->getAuthIdentifier()) {
            return $this->fail($request, 'not_found');
        }
        $r = PasskeyStore::webauthn(PasskeyStore::uvRequired())->assert($got['clientDataJSON'], $got['authenticatorData'], $got['signature'], $challenge, (string) $row->public_key, (int) $row->sign_count);
        if ($r['result'] !== WebAuthn::OK) {
            return $this->fail($request, $r['result']);
        }
        PasskeyStore::used($row, $r['count'], $r['bs']);
        $request->session()->put(RequirePasskey::SESSION, time());

        return new JsonResponse(['ok' => true, 'redirect' => $this->redirectTo($request)]);
    }

    // The list (logged in)

    public function index(): JsonResponse
    {
        $user = $this->user();
        $list = array_map(static fn ($r): array => [
            'id' => (int) $r->id,
            'name' => (string) $r->name,
            'created_at' => (string) $r->created_at,
            'last_used_at' => $r->last_used_at === null ? null : (string) $r->last_used_at,
            'synced' => (bool) $r->backup_eligible,
        ], PasskeyStore::all($user->getAuthIdentifier()));

        return new JsonResponse(['passkeys' => $list, 'max' => (int) config('draco.passkeys.max', 10)]);
    }

    public function rename(Request $request, int $passkey): JsonResponse
    {
        $user = $this->user();
        $ok = PasskeyStore::rename($user->getAuthIdentifier(), $passkey, (string) $request->input('name', ''));

        return new JsonResponse(['ok' => $ok], $ok ? 200 : 404);
    }

    /** Removing one asks for the account's password. */
    public function destroy(Request $request, int $passkey): JsonResponse
    {
        $user = $this->user();
        if (($limited = $this->limited($request)) !== null) {
            return $limited;
        }
        if (!Hash::check((string) $request->input('password', ''), (string) $user->getAuthPassword())) {
            return $this->fail($request, 'bad_password');
        }
        $ok = PasskeyStore::remove($user->getAuthIdentifier(), $passkey);

        return new JsonResponse(['ok' => $ok], $ok ? 200 : 404);
    }

    /** The challenge kept for $what, once, if it is younger than WebAuthn::TTL. */
    private function challenge(Request $request, string $what): string
    {
        $kept = $request->session()->pull('draco.passkey.' . $what);

        return is_array($kept) && count($kept) === 2 && time() - (int) $kept[1] <= WebAuthn::TTL ? (string) $kept[0] : '';
    }
}
