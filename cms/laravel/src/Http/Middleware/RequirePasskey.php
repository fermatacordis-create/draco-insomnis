<?php

declare(strict_types=1);

namespace DracoInsomnis\Laravel\Http\Middleware;

use Closure;
use DracoInsomnis\Laravel\Passkeys\PasskeyStore;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Symfony\Component\HttpFoundation\Response;

/**
 * 'draco.passkey' (docs/adr/0009): a logged-in user who has a passkey confirms it once per session
 * before going on (a second step after the password, or a fresh check before something sensitive with
 * 'draco.passkey:600', the seconds a confirmation lasts). Users without a passkey go on; logging in with
 * a passkey counts as confirmed.
 */
final class RequirePasskey
{
    public const SESSION = 'draco.passkey.confirmed_at';

    public function handle(Request $request, Closure $next, string $seconds = ''): Response
    {
        if (!(bool) config('draco.passkeys.enabled')) {
            return $next($request);
        }
        $user = Auth::guard(config('draco.passkeys.guard'))->user();
        if ($user === null || !PasskeyStore::has($user->getAuthIdentifier())) {
            return $next($request);
        }
        $at = (int) $request->session()->get(self::SESSION, 0);
        if ($at > 0 && ($seconds === '' || time() - $at <= (int) $seconds)) {
            return $next($request);
        }
        if ($request->expectsJson()) {
            return new JsonResponse(['error' => 'passkey_required', 'message' => __('draco::messages.passkey_text')], 423);
        }
        $request->session()->put('url.intended', $request->fullUrl());
        $to = config('draco.passkeys.confirm_url') ?: url(trim((string) config('draco.passkeys.prefix', 'draco/passkeys'), '/') . '/confirm');

        return redirect()->to((string) $to);
    }
}
