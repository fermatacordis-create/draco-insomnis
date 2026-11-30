<?php
declare(strict_types=1);

namespace Tests\Unit;

use DracoInsomnis\Core\WebAuthn;

/**
 * A passkey authenticator for tests (docs/adr/0009): real keys (P-256, RSA 2048, Ed25519), the CBOR
 * encoding WebAuthn uses, and the bytes a browser would send for navigator.credentials.create() and .get().
 * Each part can be spoiled to test one check at a time.
 */
final class FakeAuthenticator
{
    public string $id;
    public int $count = 0;
    /** The person's handle, when a test needs it. */
    public ?string $handle = null;
    /** @var \OpenSSLAsymmetricKey|string */
    private $private;
    private string $cose;

    public function __construct(public int $alg = -7, ?string $id = null)
    {
        $this->id = $id ?? random_bytes(32);
        if ($alg === -8) {
            $pair = sodium_crypto_sign_keypair();
            $this->private = sodium_crypto_sign_secretkey($pair);
            $this->cose = self::cbor([1 => 1, 3 => -8, -1 => 6, -2 => self::bytes(sodium_crypto_sign_publickey($pair))]);

            return;
        }
        $key = $alg === -257
            ? openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048])
            : openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        $this->private = $key;
        $d = openssl_pkey_get_details($key);
        $this->cose = $alg === -257
            ? self::cbor([1 => 3, 3 => -257, -1 => self::bytes($d['rsa']['n']), -2 => self::bytes($d['rsa']['e'])])
            : self::cbor([1 => 2, 3 => -7, -1 => 1, -2 => self::bytes(str_pad($d['ec']['x'], 32, "\0", STR_PAD_LEFT)), -3 => self::bytes(str_pad($d['ec']['y'], 32, "\0", STR_PAD_LEFT))]);
    }

    public static function clientData(string $type, string $challenge, string $origin, bool $crossOrigin = false): string
    {
        return (string) json_encode(['type' => $type, 'challenge' => $challenge, 'origin' => $origin, 'crossOrigin' => $crossOrigin], JSON_UNESCAPED_SLASHES);
    }

    /** authenticatorData; $credential adds the new passkey's ID and key (when it is created). */
    public function authData(string $rpId, int $flags, bool $credential): string
    {
        $out = hash('sha256', $rpId, true) . chr($flags | ($credential ? 0x40 : 0)) . pack('N', $this->count);
        if ($credential) {
            $out .= str_repeat("\x11", 16) . pack('n', strlen($this->id)) . $this->id . $this->cose;
        }

        return $out;
    }

    /** @return array{0: string, 1: string} clientDataJSON and attestationObject */
    public function create(string $challenge, string $origin, string $rpId, int $flags = 0x05): array
    {
        $att = self::cbor(['fmt' => 'none', 'attStmt' => [], 'authData' => self::bytes($this->authData($rpId, $flags, true))]);

        return [self::clientData('webauthn.create', $challenge, $origin), $att];
    }

    /** @return array{0: string, 1: string, 2: string} clientDataJSON, authenticatorData and signature */
    public function get(string $challenge, string $origin, string $rpId, int $flags = 0x05, bool $bump = true): array
    {
        if ($bump && $this->count > 0) {
            $this->count++;
        }
        $client = self::clientData('webauthn.get', $challenge, $origin);
        $auth = $this->authData($rpId, $flags, false);

        return [$client, $auth, $this->sign($auth . hash('sha256', $client, true))];
    }

    public function sign(string $data): string
    {
        if ($this->alg === -8) {
            return sodium_crypto_sign_detached($data, $this->private);
        }
        openssl_sign($data, $sig, $this->private, OPENSSL_ALGO_SHA256);

        return $sig;
    }

    public function idB64(): string
    {
        return WebAuthn::b64u($this->id);
    }

    /** The COSE key as WebAuthn::register() would store it. */
    public function registered(): string
    {
        return WebAuthn::b64u($this->cose);
    }

    // A small CBOR encoder (definite lengths), the counterpart of Core\Cbor for tests.

    public static function bytes(string $s): array
    {
        return ['__bytes' => $s];
    }

    public static function cbor($v): string
    {
        if (is_array($v) && array_key_exists('__bytes', $v) && count($v) === 1) {
            return self::head(2, strlen($v['__bytes'])) . $v['__bytes'];
        }
        if (is_int($v)) {
            return $v >= 0 ? self::head(0, $v) : self::head(1, -1 - $v);
        }
        if (is_string($v)) {
            return self::head(3, strlen($v)) . $v;
        }
        if (is_bool($v)) {
            return $v ? "\xf5" : "\xf4";
        }
        if ($v === null) {
            return "\xf6";
        }
        if (is_array($v) && $v !== [] && array_keys($v) === range(0, count($v) - 1)) {
            return self::head(4, count($v)) . implode('', array_map([self::class, 'cbor'], $v));
        }
        $out = self::head(5, count($v));
        foreach ($v as $k => $item) {
            $out .= self::cbor($k) . self::cbor($item);
        }

        return $out;
    }

    private static function head(int $major, int $n): string
    {
        $m = $major << 5;
        if ($n < 24) {
            return chr($m | $n);
        }
        if ($n < 0x100) {
            return chr($m | 24) . chr($n);
        }
        if ($n < 0x10000) {
            return chr($m | 25) . pack('n', $n);
        }

        return $n < 0x100000000 ? chr($m | 26) . pack('N', $n) : chr($m | 27) . pack('J', $n);
    }
}
