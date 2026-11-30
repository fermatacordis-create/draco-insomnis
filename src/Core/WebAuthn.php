<?php

declare(strict_types=1);

namespace DracoInsomnis\Core;

/**
 * Passkeys (WebAuthn Level 2/3), checked on the server with no library (docs/adr/0009). Shared by the
 * WordPress plugin and the Laravel edition; nothing here knows either.
 *
 * - creationOptions() / requestOptions(): what the browser's navigator.credentials.create() / .get()
 *   need, with binary values in base64url (the page turns them into bytes).
 * - register(): checks a new passkey and returns what to store: its ID, its COSE public key, counter
 *   and flags. Attestation is not checked («none»), as most sites do.
 * - assert(): checks a login with a stored passkey.
 *
 * Challenges are made by challenge(), kept by the caller for one use and at most 5 minutes, and passed
 * back here. Every check failing gives a short reason code, never an exception.
 */
final class WebAuthn
{
    public const OK = 'ok';
    public const BAD_DATA = 'bad_data';
    public const BAD_TYPE = 'bad_type';
    public const BAD_CHALLENGE = 'bad_challenge';
    public const BAD_ORIGIN = 'bad_origin';
    public const BAD_RP = 'bad_rp';
    public const NOT_PRESENT = 'not_present';
    public const NOT_VERIFIED = 'not_verified';
    public const BAD_KEY = 'bad_key';
    public const BAD_SIGNATURE = 'bad_signature';
    public const COUNTER = 'counter';

    /** Challenges live this long. */
    public const TTL = 300;
    public const TIMEOUT_MS = 120000;

    private const UP = 0x01;
    private const UV = 0x04;
    private const BE = 0x08;
    private const BS = 0x10;
    private const AT = 0x40;

    /** @var string */
    private $rpId;
    /** @var list<string> */
    private $origins;
    /** @var bool */
    private $requireUv;

    /**
     * @param string       $rpId      the site's host name («example.com»): passkeys are bound to it
     * @param list<string> $origins   «https://example.com» and any other address the pages are served from
     * @param bool         $requireUv require the authenticator to check the person (fingerprint, face, PIN)
     */
    public function __construct(string $rpId, array $origins, bool $requireUv = false)
    {
        $this->rpId = strtolower($rpId);
        $this->origins = array_values(array_unique(array_map(static fn (string $o): string => rtrim($o, '/'), $origins)));
        $this->requireUv = $requireUv;
    }

    /** The site address an origin list is built from: «https://example.com:8443/wp» → «https://example.com:8443». */
    public static function originOf(string $url): string
    {
        $p = parse_url($url); // phpcs:ignore WordPress.WP.AlternativeFunctions.parse_url_parse_url -- shared engine, also outside WordPress (Laravel); a full URL is always passed
        if (!is_array($p) || !isset($p['scheme'], $p['host'])) {
            return '';
        }

        return strtolower($p['scheme']) . '://' . strtolower($p['host']) . (isset($p['port']) ? ':' . $p['port'] : '');
    }

    public static function challenge(): string
    {
        return self::b64u(random_bytes(32));
    }

    public static function b64u(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }

    /** Bytes from base64url (padding optional); null when it is not base64url. */
    public static function unb64u(string $s): ?string
    {
        if ($s !== '' && preg_match('/^[A-Za-z0-9_-]+={0,2}$/', $s) !== 1) {
            return null;
        }
        $out = base64_decode(strtr(rtrim($s, '='), '-_', '+/') . str_repeat('=', (4 - strlen(rtrim($s, '=')) % 4) % 4), true);

        return $out === false ? null : $out;
    }

    /**
     * For navigator.credentials.create(). $userHandle: the person's random handle (base64url), never the
     * account's number. $exclude: their passkeys' IDs (base64url), so the same authenticator is not added twice.
     *
     * @param list<string> $exclude
     * @return array<string, mixed>
     */
    public function creationOptions(string $challenge, string $userHandle, string $name, string $displayName, string $rpName, array $exclude = []): array
    {
        return [
            'challenge' => $challenge,
            'rp' => ['id' => $this->rpId, 'name' => $rpName],
            'user' => ['id' => $userHandle, 'name' => $name, 'displayName' => $displayName],
            'pubKeyCredParams' => array_map(static fn (int $alg): array => ['type' => 'public-key', 'alg' => $alg], CoseKey::ALGORITHMS),
            'timeout' => self::TIMEOUT_MS,
            'attestation' => 'none',
            // Resident keys, so the same passkey also logs in without a password.
            'authenticatorSelection' => ['residentKey' => 'required', 'requireResidentKey' => true, 'userVerification' => $this->requireUv ? 'required' : 'preferred'],
            'excludeCredentials' => array_map(static fn (string $id): array => ['type' => 'public-key', 'id' => $id], array_values($exclude)),
        ];
    }

    /**
     * For navigator.credentials.get(). $allow: the person's passkeys (base64url), or [] to let the browser
     * offer any passkey of this site (logging in without a password).
     *
     * @param list<string> $allow
     * @return array<string, mixed>
     */
    public function requestOptions(string $challenge, array $allow = []): array
    {
        return [
            'challenge' => $challenge,
            'rpId' => $this->rpId,
            'timeout' => self::TIMEOUT_MS,
            'userVerification' => $this->requireUv ? 'required' : 'preferred',
            'allowCredentials' => array_map(static fn (string $id): array => ['type' => 'public-key', 'id' => $id], array_values($allow)),
        ];
    }

    /**
     * A new passkey. $clientDataJson and $attestationObject are the bytes the browser gave.
     *
     * @return array{result: string, id: string, key: string, alg: int, count: int, uv: bool, be: bool, bs: bool, aaguid: string}
     *         id: base64url; key: the COSE key's CBOR, base64url; aaguid: hex
     */
    public function register(string $clientDataJson, string $attestationObject, string $challenge): array
    {
        $fail = static fn (string $why): array => ['result' => $why, 'id' => '', 'key' => '', 'alg' => 0, 'count' => 0, 'uv' => false, 'be' => false, 'bs' => false, 'aaguid' => ''];
        $client = $this->clientData($clientDataJson, 'webauthn.create', $challenge);
        if ($client !== self::OK) {
            return $fail($client);
        }
        try {
            $att = Cbor::decode($attestationObject);
        } catch (\InvalidArgumentException $e) {
            return $fail(self::BAD_DATA);
        }
        if (!is_array($att) || !($att['authData'] ?? null) instanceof CborBytes || !is_string($att['fmt'] ?? null)) {
            return $fail(self::BAD_DATA);
        }
        $auth = $this->authData($att['authData']->value);
        if (is_string($auth)) {
            return $fail($auth);
        }
        if ($auth['credential'] === null) {
            return $fail(self::BAD_DATA);
        }
        $key = CoseKey::fromCbor($auth['credential']['key']);
        if ($key === null) {
            return $fail(self::BAD_KEY);
        }

        return [
            'result' => self::OK,
            'id' => self::b64u($auth['credential']['id']),
            'key' => self::b64u($auth['credential']['key']),
            'alg' => $key->alg,
            'count' => $auth['count'],
            'uv' => $auth['uv'],
            'be' => $auth['be'],
            'bs' => $auth['bs'],
            'aaguid' => bin2hex($auth['credential']['aaguid']),
        ];
    }

    /**
     * A login with a stored passkey. $storedKey: the COSE key as register() gave it (base64url); $storedCount:
     * its counter. The caller looks the passkey up by the ID the browser sent and stores the new counter.
     *
     * @return array{result: string, count: int, uv: bool, be: bool, bs: bool}
     */
    public function assert(string $clientDataJson, string $authenticatorData, string $signature, string $challenge, string $storedKey, int $storedCount): array
    {
        $fail = static fn (string $why): array => ['result' => $why, 'count' => $storedCount, 'uv' => false, 'be' => false, 'bs' => false];
        $client = $this->clientData($clientDataJson, 'webauthn.get', $challenge);
        if ($client !== self::OK) {
            return $fail($client);
        }
        $auth = $this->authData($authenticatorData);
        if (is_string($auth)) {
            return $fail($auth);
        }
        $raw = self::unb64u($storedKey);
        $key = $raw === null ? null : CoseKey::fromCbor($raw);
        if ($key === null) {
            return $fail(self::BAD_KEY);
        }
        if (!$key->verify($authenticatorData . hash('sha256', $clientDataJson, true), $signature)) {
            return $fail(self::BAD_SIGNATURE);
        }
        // A counter that does not go up means a copy of the key (synced passkeys keep it at 0).
        if (($auth['count'] !== 0 || $storedCount !== 0) && $auth['count'] <= $storedCount) {
            return $fail(self::COUNTER);
        }

        return ['result' => self::OK, 'count' => $auth['count'], 'uv' => $auth['uv'], 'be' => $auth['be'], 'bs' => $auth['bs']];
    }

    private function clientData(string $json, string $type, string $challenge): string
    {
        $c = json_decode($json, true);
        if (!is_array($c)) {
            return self::BAD_DATA;
        }
        if (($c['type'] ?? '') !== $type) {
            return self::BAD_TYPE;
        }
        if (!is_string($c['challenge'] ?? null) || $challenge === '' || !hash_equals(rtrim($challenge, '='), rtrim($c['challenge'], '='))) {
            return self::BAD_CHALLENGE;
        }
        // Not inside a frame of another site.
        if (!is_string($c['origin'] ?? null) || !in_array(rtrim($c['origin'], '/'), $this->origins, true) || ($c['crossOrigin'] ?? false) === true) {
            return self::BAD_ORIGIN;
        }

        return self::OK;
    }

    /**
     * @return string|array{count: int, uv: bool, be: bool, bs: bool, credential: array{aaguid: string, id: string, key: string}|null}
     */
    private function authData(string $a)
    {
        if (strlen($a) < 37) {
            return self::BAD_DATA;
        }
        if (!hash_equals(hash('sha256', $this->rpId, true), substr($a, 0, 32))) {
            return self::BAD_RP;
        }
        $flags = ord($a[32]);
        if (($flags & self::UP) === 0) {
            return self::NOT_PRESENT;
        }
        if ($this->requireUv && ($flags & self::UV) === 0) {
            return self::NOT_VERIFIED;
        }
        $count = unpack('N', substr($a, 33, 4))[1];
        $credential = null;
        if (($flags & self::AT) !== 0) {
            if (strlen($a) < 55) {
                return self::BAD_DATA;
            }
            $aaguid = substr($a, 37, 16);
            $len = unpack('n', substr($a, 53, 2))[1];
            if ($len < 16 || $len > 1023 || strlen($a) < 55 + $len + 1) {
                return self::BAD_DATA;
            }
            $id = substr($a, 55, $len);
            try {
                [, $used] = Cbor::decodeFirst($a, 55 + $len);
            } catch (\InvalidArgumentException $e) {
                return self::BAD_KEY;
            }
            $credential = ['aaguid' => $aaguid, 'id' => $id, 'key' => substr($a, 55 + $len, $used)];
        }

        return ['count' => (int) $count, 'uv' => ($flags & self::UV) !== 0, 'be' => ($flags & self::BE) !== 0, 'bs' => ($flags & self::BS) !== 0, 'credential' => $credential];
    }
}
