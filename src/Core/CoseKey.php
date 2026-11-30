<?php

declare(strict_types=1);

namespace DracoInsomnis\Core;

/**
 * A passkey's public key as WebAuthn gives it (COSE, RFC 9052/9053), checked and used to verify
 * signatures (docs/adr/0009). The three algorithms browsers and authenticators use: ES256 (P-256),
 * RS256 and EdDSA (Ed25519). The key is stored as its CBOR bytes and read again at each login.
 */
final class CoseKey
{
    public const ES256 = -7;
    public const RS256 = -257;
    public const EDDSA = -8;
    public const ALGORITHMS = [self::ES256, self::EDDSA, self::RS256];

    private const P256_SPKI = "\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00";
    private const RSA_OID = "\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00";

    /** @var int */
    public $alg;
    /** PEM for ES256 and RS256; the raw 32 bytes for EdDSA. @var string */
    private $key;

    private function __construct(int $alg, string $key)
    {
        $this->alg = $alg;
        $this->key = $key;
    }

    /** A COSE key from its CBOR bytes; null when it is not one of the three, or is malformed. */
    public static function fromCbor(string $cbor): ?self
    {
        try {
            $m = Cbor::decode($cbor);
        } catch (\InvalidArgumentException $e) {
            return null;
        }

        return is_array($m) ? self::fromMap($m) : null;
    }

    /** @param array<int|string, mixed> $m */
    public static function fromMap(array $m): ?self
    {
        $kty = $m[1] ?? null;
        $alg = $m[3] ?? null;
        $b = static fn ($v): string => $v instanceof CborBytes ? $v->value : '';
        if ($kty === 2 && $alg === self::ES256 && ($m[-1] ?? null) === 1) {
            $x = $b($m[-2] ?? null);
            $y = $b($m[-3] ?? null);
            if (strlen($x) !== 32 || strlen($y) !== 32) {
                return null;
            }
            $pem = self::pem(self::P256_SPKI . "\x04" . $x . $y);

            return openssl_pkey_get_public($pem) !== false ? new self(self::ES256, $pem) : null;
        }
        if ($kty === 3 && $alg === self::RS256) {
            $n = $b($m[-1] ?? null);
            $e = $b($m[-2] ?? null);
            if (strlen($n) < 256 || strlen($n) > 1024 || $e === '' || strlen($e) > 8) {
                return null; // at least 2048 bits
            }
            $rsa = self::der(0x30, self::derInt($n) . self::derInt($e));
            $pem = self::pem(self::der(0x30, self::RSA_OID . self::der(0x03, "\x00" . $rsa)));

            return openssl_pkey_get_public($pem) !== false ? new self(self::RS256, $pem) : null;
        }
        if ($kty === 1 && $alg === self::EDDSA && ($m[-1] ?? null) === 6) {
            $x = $b($m[-2] ?? null);

            return strlen($x) === 32 && function_exists('sodium_crypto_sign_verify_detached') ? new self(self::EDDSA, $x) : null;
        }

        return null;
    }

    /** Whether $signature is this key's signature of $data. */
    public function verify(string $data, string $signature): bool
    {
        if ($this->alg === self::EDDSA) {
            try {
                return strlen($signature) === 64 && sodium_crypto_sign_verify_detached($signature, $data, $this->key);
            } catch (\SodiumException $e) {
                return false;
            }
        }

        return openssl_verify($data, $signature, $this->key, OPENSSL_ALGO_SHA256) === 1;
    }

    private static function pem(string $der): string
    {
        return "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END PUBLIC KEY-----\n";
    }

    private static function derInt(string $bytes): string
    {
        $bytes = ltrim($bytes, "\x00");
        if ($bytes === '' || (ord($bytes[0]) & 0x80) !== 0) {
            $bytes = "\x00" . $bytes;
        }

        return self::der(0x02, $bytes);
    }

    private static function der(int $tag, string $body): string
    {
        $len = strlen($body);
        if ($len < 0x80) {
            return chr($tag) . chr($len) . $body;
        }
        $l = ltrim(pack('N', $len), "\x00");

        return chr($tag) . chr(0x80 | strlen($l)) . $l . $body;
    }
}
