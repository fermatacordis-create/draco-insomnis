<?php

declare(strict_types=1);

namespace DracoInsomnis\Login;

use DracoInsomnis\Core\WebAuthn;

defined('ABSPATH') || exit;

/**
 * Each person's passkeys (docs/adr/0009), in user meta like the login app's secret. A passkey keeps only
 * a public key, so nothing here is secret. A random handle per person, not the account's number, is what
 * the authenticator holds and gives back when logging in without a password.
 *
 * Challenges are made here, kept 5 minutes and used once (WebAuthn::TTL).
 */
final class Passkeys
{
    public const META = '_draco_passkeys';
    public const HANDLE = '_draco_passkey_handle';
    public const MAX = 10;
    private const CHALLENGE = 'draco_pk_';

    /** The checker for this site: its host name, and the addresses its pages are served from. */
    public static function webauthn(bool $requireUv = false): WebAuthn
    {
        $host = (string) wp_parse_url(home_url(), PHP_URL_HOST);
        $origins = array_filter(array_unique([WebAuthn::originOf(home_url()), WebAuthn::originOf(site_url()), WebAuthn::originOf(admin_url()), WebAuthn::originOf(wp_login_url())]));

        return new WebAuthn((string) apply_filters('draco_insomnis_passkey_rp_id', $host), array_values((array) apply_filters('draco_insomnis_passkey_origins', $origins)), $requireUv);
    }

    /** Passkeys need a secure page (https, or localhost) and PHP's OpenSSL. */
    public static function available(): bool
    {
        $host = (string) wp_parse_url(home_url(), PHP_URL_HOST);

        return function_exists('openssl_verify') && (is_ssl() || str_starts_with(home_url(), 'https://') || in_array($host, ['localhost', '127.0.0.1'], true) || str_ends_with($host, '.localhost'));
    }

    /** @return list<array{id: string, key: string, alg: int, count: int, name: string, created: int, used: int, uv: bool, be: bool, bs: bool, aaguid: string}> */
    public static function all(int $userId): array
    {
        $list = get_user_meta($userId, self::META, true);

        return is_array($list) ? array_values(array_filter($list, static fn ($p): bool => is_array($p) && isset($p['id'], $p['key']))) : [];
    }

    public static function has(int $userId): bool
    {
        return self::all($userId) !== [];
    }

    /** @return list<string> their IDs, base64url */
    public static function ids(int $userId): array
    {
        return array_column(self::all($userId), 'id');
    }

    /** @return array<string, mixed>|null */
    public static function find(int $userId, string $id): ?array
    {
        foreach (self::all($userId) as $p) {
            if (hash_equals((string) $p['id'], $id)) {
                return $p;
            }
        }

        return null;
    }

    /** The person's handle (base64url of 32 random bytes), made the first time. */
    public static function handle(int $userId): string
    {
        $h = (string) get_user_meta($userId, self::HANDLE, true);
        if (preg_match('/^[A-Za-z0-9_-]{43}$/', $h) !== 1) {
            $h = WebAuthn::b64u(random_bytes(32));
            update_user_meta($userId, self::HANDLE, $h);
        }

        return $h;
    }

    /** The account a handle belongs to, or 0. */
    public static function userByHandle(string $handle): int
    {
        if (preg_match('/^[A-Za-z0-9_-]{43}$/', $handle) !== 1) {
            return 0;
        }
        $ids = get_users(['meta_key' => self::HANDLE, 'meta_value' => $handle, 'fields' => 'ID', 'number' => 2]); // phpcs:ignore WordPress.DB.SlowDBQuery -- one indexed meta lookup per passwordless login

        return count($ids) === 1 ? (int) $ids[0] : 0;
    }

    /**
     * Stores a passkey WebAuthn::register() accepted. 'full' (10 already), 'duplicate' or 'ok'.
     *
     * @param array{id: string, key: string, alg: int, count: int, uv: bool, be: bool, bs: bool, aaguid: string} $reg
     */
    public static function add(int $userId, array $reg, string $name): string
    {
        $list = self::all($userId);
        if (count($list) >= self::MAX) {
            return 'full';
        }
        if (self::find($userId, $reg['id']) !== null || self::owner($reg['id']) !== 0) {
            return 'duplicate';
        }
        $list[] = [
            'id' => $reg['id'],
            'key' => $reg['key'],
            'alg' => $reg['alg'],
            'count' => $reg['count'],
            'name' => self::cleanName($name, count($list) + 1),
            'created' => time(),
            'used' => 0,
            'uv' => $reg['uv'],
            'be' => $reg['be'],
            'bs' => $reg['bs'],
            'aaguid' => $reg['aaguid'],
        ];
        update_user_meta($userId, self::META, $list);

        return 'ok';
    }

    /** Whose passkey this ID is (passkey IDs are unique per site), or 0. */
    public static function owner(string $id): int
    {
        foreach (get_users(['meta_key' => self::META, 'fields' => 'ID']) as $uid) { // phpcs:ignore WordPress.DB.SlowDBQuery -- only people with passkeys, once when one is added
            if (self::find((int) $uid, $id) !== null) {
                return (int) $uid;
            }
        }

        return 0;
    }

    public static function cleanName(string $name, int $n): string
    {
        $name = trim(preg_replace('/\s+/u', ' ', wp_strip_all_tags($name)) ?? '');
        /* translators: %d: number of the passkey */
        return $name !== '' ? mb_substr($name, 0, 60) : sprintf(__('Passkey %d', 'draco-insomnis'), $n);
    }

    /** After a login with it: the new counter and when. */
    public static function used(int $userId, string $id, int $count, bool $bs): void
    {
        $list = self::all($userId);
        foreach ($list as &$p) {
            if (hash_equals((string) $p['id'], $id)) {
                $p['count'] = $count;
                $p['used'] = time();
                $p['bs'] = $bs;
            }
        }
        unset($p);
        update_user_meta($userId, self::META, $list);
    }

    public static function rename(int $userId, string $id, string $name): bool
    {
        $list = self::all($userId);
        $done = false;
        foreach ($list as $i => &$p) {
            if (hash_equals((string) $p['id'], $id)) {
                $p['name'] = self::cleanName($name, $i + 1);
                $done = true;
            }
        }
        unset($p);
        if ($done) {
            update_user_meta($userId, self::META, $list);
        }

        return $done;
    }

    public static function remove(int $userId, string $id): bool
    {
        $list = self::all($userId);
        $left = array_values(array_filter($list, static fn (array $p): bool => !hash_equals((string) $p['id'], $id)));
        if (count($left) === count($list)) {
            return false;
        }
        $left === [] ? delete_user_meta($userId, self::META) : update_user_meta($userId, self::META, $left);
        if ($left === []) {
            PasskeyOnly::set($userId, false); // no passkey left: «only with my passkey» ends with it
        }

        return true;
    }

    public static function removeAll(int $userId): int
    {
        $n = count(self::all($userId));
        delete_user_meta($userId, self::META);
        PasskeyOnly::set($userId, false);

        return $n;
    }

    /** A new challenge for $what (such as 'reg_12' or 'login_<id>'), kept for one use. */
    public static function newChallenge(string $what): string
    {
        $c = WebAuthn::challenge();
        set_transient(self::CHALLENGE . md5($what), $c, WebAuthn::TTL);

        return $c;
    }

    /** The challenge kept for $what, removed so it cannot be used again ('' when none or expired). */
    public static function takeChallenge(string $what): string
    {
        $c = get_transient(self::CHALLENGE . md5($what));
        delete_transient(self::CHALLENGE . md5($what));

        return is_string($c) ? $c : '';
    }

    /**
     * The page's side: turns the options into what navigator.credentials wants, and the answer into
     * base64url fields of the form. A button with data-draco-passkey="create" or "get" and
     * data-options='{…}' fills the form's hidden fields and sends it; data-auto starts it at once.
     */
    public static function script(): string
    {
        return '(function(){if(window.dracoPasskeyReady){return;}window.dracoPasskeyReady=true;'
            . 'var b=function(s){s=s.replace(/-/g,"+").replace(/_/g,"/");while(s.length%4){s+="=";}var r=atob(s),a=new Uint8Array(r.length);for(var i=0;i<r.length;i++){a[i]=r.charCodeAt(i);}return a;};'
            . 'var e=function(x){var a=new Uint8Array(x),s="";for(var i=0;i<a.length;i++){s+=String.fromCharCode(a[i]);}return btoa(s).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");};'
            . 'var put=function(f,n,v){var i=f.querySelector("input[name=\""+n+"\"]");if(!i){i=document.createElement("input");i.type="hidden";i.name=n;f.appendChild(i);}i.value=v;};'
            . 'var run=function(btn){var f=btn.form,o=JSON.parse(btn.getAttribute("data-options")),k=btn.getAttribute("data-draco-passkey"),m=f.querySelector(".draco-pk-msg");'
            . 'if(!window.PublicKeyCredential||!navigator.credentials){if(m){m.textContent=btn.getAttribute("data-unsupported");m.hidden=false;}return;}'
            . 'o.challenge=b(o.challenge);(o.excludeCredentials||o.allowCredentials||[]).forEach(function(c){c.id=b(c.id);});if(o.user){o.user.id=b(o.user.id);}'
            . 'btn.disabled=true;if(m){m.hidden=true;}'
            . 'var p=k==="create"?navigator.credentials.create({publicKey:o}):navigator.credentials.get({publicKey:o});'
            . 'p.then(function(c){var r=c.response;put(f,"pk_id",c.id);put(f,"pk_client",e(r.clientDataJSON));'
            . 'if(k==="create"){put(f,"pk_attestation",e(r.attestationObject));}else{put(f,"pk_auth",e(r.authenticatorData));put(f,"pk_sig",e(r.signature));put(f,"pk_handle",r.userHandle?e(r.userHandle):"");}'
            . 'HTMLFormElement.prototype.submit.call(f);})["catch"](function(){btn.disabled=false;if(m){m.textContent=btn.getAttribute("data-cancelled");m.hidden=false;}});};'
            . 'document.addEventListener("click",function(ev){var t=ev.target.closest&&ev.target.closest("[data-draco-passkey]");if(t){ev.preventDefault();run(t);}});'
            . 'var go=function(){document.querySelectorAll("[data-draco-passkey][data-auto]").forEach(function(t){run(t);});};'
            . 'if(document.readyState==="loading"){document.addEventListener("DOMContentLoaded",go);}else{go();}})();';
    }

    /** The form's button for the script above. */
    public static function button(string $kind, array $options, string $label, string $class = 'button button-primary', bool $auto = false): string
    {
        return '<button type="button" class="' . esc_attr($class) . '" data-draco-passkey="' . esc_attr($kind) . '" data-options="' . esc_attr((string) wp_json_encode($options)) . '"'
            . ' data-unsupported="' . esc_attr__('This browser cannot use passkeys.', 'draco-insomnis') . '" data-cancelled="' . esc_attr__('The passkey was not used. Try again, or use another way below.', 'draco-insomnis') . '"'
            . ($auto ? ' data-auto="1"' : '') . '>' . esc_html($label) . '</button><p class="draco-pk-msg" role="alert" style="clear:both;margin:10px 0 0" hidden></p>';
    }

    /** What the script posted, as bytes; null when something is missing or not base64url. @return array<string, string>|null */
    public static function posted(bool $create): ?array
    {
        $fields = $create ? ['pk_id', 'pk_client', 'pk_attestation'] : ['pk_id', 'pk_client', 'pk_auth', 'pk_sig'];
        $out = [];
        foreach ($fields as $f) {
            $v = isset($_POST[$f]) && is_string($_POST[$f]) ? trim(wp_unslash($_POST[$f])) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- the caller checked the nonce; base64url is checked next
            $bytes = $f === 'pk_id' ? (WebAuthn::unb64u($v) !== null && $v !== '' ? $v : null) : WebAuthn::unb64u($v);
            if ($bytes === null || $bytes === '') {
                return null;
            }
            $out[$f] = $bytes;
        }
        if (!$create) {
            $h = isset($_POST['pk_handle']) && is_string($_POST['pk_handle']) ? trim(wp_unslash($_POST['pk_handle'])) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- checked against the stored handle
            $out['pk_handle'] = preg_match('/^[A-Za-z0-9_-]{0,64}$/', $h) === 1 ? $h : '';
        }

        return $out;
    }
}
