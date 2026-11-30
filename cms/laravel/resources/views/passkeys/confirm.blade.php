<!DOCTYPE html>
<html lang="{{ str_replace('_', '-', app()->getLocale()) }}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<meta name="csrf-token" content="{{ csrf_token() }}">
<title>{{ __('draco::messages.passkey_title') }}</title>
<style>
body{font:16px/1.5 system-ui,sans-serif;background:#f4f5f7;color:#1d2327;display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0;padding:20px;box-sizing:border-box}
main{background:#fff;border-radius:12px;padding:32px;max-width:420px;width:100%;box-shadow:0 2px 12px rgba(0,0,0,.08);text-align:center}
button{margin-top:16px;padding:10px 18px;border:0;border-radius:8px;background:#2271b1;color:#fff;font:inherit;cursor:pointer;width:100%}
button[disabled]{opacity:.6;cursor:wait}
#draco-passkey-message{color:#b32d2e;font-size:14px;margin-top:12px}
</style>
</head>
<body>
<main>
<h1 style="font-size:20px">{{ __('draco::messages.passkey_title') }}</h1>
<p>{{ __('draco::messages.passkey_text') }}</p>
<button type="button" data-draco-passkey="confirm" data-auto data-cancelled="{{ __('draco::messages.passkey_cancelled') }}" data-unsupported="{{ __('draco::messages.passkey_unsupported') }}">{{ __('draco::messages.passkey_button') }}</button>
<p id="draco-passkey-message" role="alert" hidden></p>
</main>
@dracoPasskeys
</body>
</html>
