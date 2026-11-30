<?php

declare(strict_types=1);

namespace DracoInsomnis\Core;

/**
 * A small CBOR decoder (RFC 8949) for what WebAuthn sends: the attestation object and COSE public keys
 * (docs/adr/0009). Byte strings come back as CborBytes, so they are never mistaken for text. Floats,
 * tags and indefinite lengths are read too; anything malformed throws \InvalidArgumentException.
 */
final class Cbor
{
    private const MAX_DEPTH = 16;

    /** The whole of $data as one CBOR item. */
    public static function decode(string $data): mixed
    {
        $offset = 0;
        $value = self::item($data, $offset, 0);
        if ($offset !== strlen($data)) {
            throw new \InvalidArgumentException('cbor: trailing bytes');
        }

        return $value;
    }

    /**
     * The first CBOR item of $data and how many bytes it took (authenticator data has a COSE key followed
     * by optional extensions).
     *
     * @return array{0: mixed, 1: int}
     */
    public static function decodeFirst(string $data, int $offset = 0): array
    {
        $start = $offset;
        $value = self::item($data, $offset, 0);

        return [$value, $offset - $start];
    }

    private static function item(string $d, int &$o, int $depth): mixed
    {
        if ($depth > self::MAX_DEPTH) {
            throw new \InvalidArgumentException('cbor: too deep');
        }
        $b = self::byte($d, $o);
        $major = $b >> 5;
        $info = $b & 0x1f;
        if ($major === 7) {
            return self::simple($d, $o, $info);
        }
        if ($info === 31) {
            return self::indefinite($d, $o, $major, $depth);
        }
        $n = self::length($d, $o, $info);
        switch ($major) {
            case 0:
                return $n;
            case 1:
                return -1 - $n;
            case 2:
                return new CborBytes(self::take($d, $o, $n));
            case 3:
                return self::take($d, $o, $n);
            case 4:
                $out = [];
                for ($i = 0; $i < $n; $i++) {
                    $out[] = self::item($d, $o, $depth + 1);
                }

                return $out;
            case 5:
                $out = [];
                for ($i = 0; $i < $n; $i++) {
                    $key = self::item($d, $o, $depth + 1);
                    if (!is_int($key) && !is_string($key)) {
                        throw new \InvalidArgumentException('cbor: map key');
                    }
                    $out[$key] = self::item($d, $o, $depth + 1);
                }

                return $out;
            default: // 6: a tag; the value inside is what counts here
                return self::item($d, $o, $depth + 1);
        }
    }

    private static function indefinite(string $d, int &$o, int $major, int $depth): mixed
    {
        if ($major === 2 || $major === 3) {
            $s = '';
            while (ord($d[$o] ?? "\xff") !== 0xff) {
                $part = self::item($d, $o, $depth + 1);
                $s .= $part instanceof CborBytes ? $part->value : (is_string($part) ? $part : throw new \InvalidArgumentException('cbor: chunk'));
            }
            $o++;

            return $major === 2 ? new CborBytes($s) : $s;
        }
        if ($major === 4 || $major === 5) {
            $out = [];
            while (true) {
                if ($o >= strlen($d)) {
                    throw new \InvalidArgumentException('cbor: no break');
                }
                if (ord($d[$o]) === 0xff) {
                    $o++;

                    return $out;
                }
                if ($major === 4) {
                    $out[] = self::item($d, $o, $depth + 1);
                } else {
                    $key = self::item($d, $o, $depth + 1);
                    if (!is_int($key) && !is_string($key)) {
                        throw new \InvalidArgumentException('cbor: map key');
                    }
                    $out[$key] = self::item($d, $o, $depth + 1);
                }
            }
        }
        throw new \InvalidArgumentException('cbor: indefinite length');
    }

    private static function simple(string $d, int &$o, int $info): mixed
    {
        switch ($info) {
            case 20:
                return false;
            case 21:
                return true;
            case 22:
            case 23:
                return null;
            case 25:
                return self::half(self::take($d, $o, 2));
            case 26:
                return unpack('G', self::take($d, $o, 4))[1];
            case 27:
                return unpack('E', self::take($d, $o, 8))[1];
            default:
                throw new \InvalidArgumentException('cbor: simple value');
        }
    }

    private static function half(string $two): float
    {
        $h = (ord($two[0]) << 8) | ord($two[1]);
        $exp = ($h >> 10) & 0x1f;
        $mant = $h & 0x3ff;
        $val = $exp === 0 ? $mant * 2 ** -24 : ($exp !== 31 ? ($mant + 1024) * 2 ** ($exp - 25) : ($mant === 0 ? INF : NAN));

        return ($h & 0x8000) !== 0 ? -$val : $val;
    }

    private static function length(string $d, int &$o, int $info): int
    {
        if ($info < 24) {
            return $info;
        }
        $bytes = [24 => 1, 25 => 2, 26 => 4, 27 => 8][$info] ?? 0;
        if ($bytes === 0) {
            throw new \InvalidArgumentException('cbor: length');
        }
        $n = 0;
        foreach (str_split(self::take($d, $o, $bytes)) as $c) {
            if ($n > (PHP_INT_MAX >> 8)) {
                throw new \InvalidArgumentException('cbor: too large');
            }
            $n = ($n << 8) | ord($c);
        }

        return $n;
    }

    private static function byte(string $d, int &$o): int
    {
        if ($o >= strlen($d)) {
            throw new \InvalidArgumentException('cbor: truncated');
        }

        return ord($d[$o++]);
    }

    private static function take(string $d, int &$o, int $n): string
    {
        if ($n < 0 || $o + $n > strlen($d)) {
            throw new \InvalidArgumentException('cbor: truncated');
        }
        $s = substr($d, $o, $n);
        $o += $n;

        return $s;
    }
}
