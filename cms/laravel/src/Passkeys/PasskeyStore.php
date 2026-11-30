<?php

declare(strict_types=1);

namespace DracoInsomnis\Laravel\Passkeys;

use DracoInsomnis\Core\WebAuthn;
use Illuminate\Database\ConnectionInterface;
use Illuminate\Support\Facades\DB;

/**
 * Passkeys of each user (docs/adr/0009), in draco_passkeys and draco_passkey_handles. The same rules as
 * the WordPress plugin: public keys only, a random handle per user, at most config('draco.passkeys.max'),
 * one passkey belongs to one account.
 */
final class PasskeyStore
{
    private static function db(): ConnectionInterface
    {
        return DB::connection(config('draco.connection'));
    }

    /** The checker for this app: APP_URL's host and address unless set in config. */
    public static function webauthn(bool $requireUv): WebAuthn
    {
        $url = (string) config('app.url');
        $rp = (string) (config('draco.passkeys.rp_id') ?: parse_url($url, PHP_URL_HOST));
        $origins = (array) config('draco.passkeys.origins', []);
        if ($origins === []) {
            $origins = [WebAuthn::originOf($url)];
        }

        return new WebAuthn($rp, array_values(array_filter(array_map('strval', $origins))), $requireUv);
    }

    public static function uvRequired(): bool
    {
        return config('draco.passkeys.user_verification') === 'required';
    }

    /** @return list<object> */
    public static function all(int|string $userId): array
    {
        return self::db()->table('draco_passkeys')->where('user_id', $userId)->orderBy('id')->get()->all();
    }

    public static function has(int|string $userId): bool
    {
        return self::db()->table('draco_passkeys')->where('user_id', $userId)->exists();
    }

    /** @return list<string> their IDs, base64url */
    public static function ids(int|string $userId): array
    {
        return array_map(static fn ($r): string => (string) $r->credential_id, self::all($userId));
    }

    public static function find(string $credentialId): ?object
    {
        return self::db()->table('draco_passkeys')->where('credential_hash', hash('sha256', $credentialId))->first();
    }

    public static function handle(int|string $userId): string
    {
        $h = self::db()->table('draco_passkey_handles')->where('user_id', $userId)->value('handle');
        if (is_string($h) && $h !== '') {
            return $h;
        }
        $h = WebAuthn::b64u(random_bytes(32));
        self::db()->table('draco_passkey_handles')->insert(['user_id' => $userId, 'handle' => $h]);

        return $h;
    }

    public static function userByHandle(string $handle): int|string|null
    {
        if (preg_match('/^[A-Za-z0-9_-]{43}$/', $handle) !== 1) {
            return null;
        }
        $id = self::db()->table('draco_passkey_handles')->where('handle', $handle)->value('user_id');

        return $id === null ? null : $id;
    }

    /**
     * 'ok', 'full' or 'duplicate'.
     *
     * @param array{id: string, key: string, alg: int, count: int, uv: bool, be: bool, bs: bool, aaguid: string} $reg
     */
    public static function add(int|string $userId, array $reg, string $name): string
    {
        $count = count(self::all($userId));
        if ($count >= (int) config('draco.passkeys.max', 10)) {
            return 'full';
        }
        if (self::find($reg['id']) !== null) {
            return 'duplicate';
        }
        self::db()->table('draco_passkeys')->insert([
            'user_id' => $userId,
            'credential_hash' => hash('sha256', $reg['id']),
            'credential_id' => $reg['id'],
            'public_key' => $reg['key'],
            'alg' => $reg['alg'],
            'sign_count' => $reg['count'],
            'name' => self::cleanName($name, $count + 1),
            'user_verified' => $reg['uv'],
            'backup_eligible' => $reg['be'],
            'backed_up' => $reg['bs'],
            'aaguid' => $reg['aaguid'],
            'created_at' => now(),
        ]);

        return 'ok';
    }

    public static function cleanName(string $name, int $n): string
    {
        $name = trim((string) preg_replace('/\s+/u', ' ', strip_tags($name)));

        return $name !== '' ? mb_substr($name, 0, 60) : 'Passkey ' . $n;
    }

    public static function used(object $row, int $count, bool $backedUp): void
    {
        self::db()->table('draco_passkeys')->where('id', $row->id)->update(['sign_count' => $count, 'backed_up' => $backedUp, 'last_used_at' => now()]);
    }

    public static function rename(int|string $userId, int $id, string $name): bool
    {
        return self::db()->table('draco_passkeys')->where('user_id', $userId)->where('id', $id)->update(['name' => self::cleanName($name, $id)]) > 0;
    }

    public static function remove(int|string $userId, int $id): bool
    {
        return self::db()->table('draco_passkeys')->where('user_id', $userId)->where('id', $id)->delete() > 0;
    }

    public static function removeAll(int|string $userId): int
    {
        return self::db()->table('draco_passkeys')->where('user_id', $userId)->delete();
    }
}
