<?php

declare(strict_types=1);

namespace DracoInsomnis\Core;

/**
 * Uploaded files through ClamAV before the application sees them (docs/adr/0008). Same engine for the
 * server edition (every PHP site), the WordPress plugin and Laravel.
 *
 * Modes: "off", "log" (write down what ClamAV finds, let it through) and "block" (refuse the request).
 * It fails open: no clamd, a clamd that does not answer, a file over clamd's limit or a request that
 * runs out of time all let the upload through, and only the first is not written down.
 */
final class UploadScan
{
    public const ENDPOINT = 'clam:upload';
    /** At most this long on one request's files; whatever is left after it goes through unscanned. */
    public const BUDGET = 20;
    /** At most this many files per request (a form with hundreds of files is not checked file by file). */
    public const MAX_FILES = 20;

    public function __construct(private Host $host, private Clam $clam)
    {
    }

    /**
     * The uploaded files of a request, from PHP's $_FILES (nested fields included), without failed or
     * empty ones.
     *
     * @param array<string, mixed> $files
     * @param (callable(string): bool)|null $isUpload is_uploaded_file() by default
     * @return list<array{field: string, name: string, tmp: string, size: int}>
     */
    public static function files(array $files, ?callable $isUpload = null): array
    {
        $isUpload ??= static fn (string $p): bool => is_uploaded_file($p);
        $out = [];
        foreach ($files as $field => $f) {
            if (!is_array($f) || !isset($f['tmp_name'])) {
                continue;
            }
            $walk = static function ($tmp, $name, $error, $size, string $key) use (&$walk, &$out, $isUpload): void {
                if (is_array($tmp)) {
                    foreach ($tmp as $k => $t) {
                        $walk($t, is_array($name) ? ($name[$k] ?? '') : '', is_array($error) ? ($error[$k] ?? 1) : 1, is_array($size) ? ($size[$k] ?? 0) : 0, $key . '[' . $k . ']');
                    }

                    return;
                }
                if ((int) $error !== UPLOAD_ERR_OK || !is_string($tmp) || $tmp === '' || !$isUpload($tmp)) {
                    return;
                }
                $out[] = ['field' => $key, 'name' => substr(basename((string) $name), 0, 190), 'tmp' => $tmp, 'size' => (int) $size];
            };
            $walk($f['tmp_name'], $f['name'] ?? '', $f['error'] ?? UPLOAD_ERR_OK, $f['size'] ?? 0, (string) $field);
        }

        return $out;
    }

    /**
     * Scans the files; writes down what clamd finds. In "block" mode, returns the first infected file
     * (the caller refuses the request); otherwise null.
     *
     * @param list<array{field: string, name: string, tmp: string, size: int}> $files
     * @return array{name: string, signature: string}|null
     */
    public function check(Request $r, string $mode, array $files, ?callable $clock = null): ?array
    {
        if ($mode === 'off' || $files === []) {
            return null;
        }
        $clock ??= static fn (): float => microtime(true);
        $until = $clock() + self::BUDGET;
        $stop = null;
        foreach (array_slice($files, 0, self::MAX_FILES) as $f) {
            if ($clock() > $until) {
                break;
            }
            $res = $this->clam->scanFile($f['tmp']);
            if ($res['status'] === Clam::ERROR && $res['detail'] === 'no clamd') {
                return null; // nothing to talk to here (shared hosting): nothing to write down either
            }
            if ($res['status'] === Clam::ERROR) {
                // Once an hour per site, so a clamd that is down does not fill the log.
                if ($this->host->bump('draco_clam_error', 3600) === 1) {
                    $this->record($r, 'clam:error', $f['name'], $res['detail'], false);
                }
                continue;
            }
            if ($res['status'] !== Clam::INFECTED) {
                continue;
            }
            $this->record($r, self::ENDPOINT, $f['name'], $res['signature'], $mode === 'block');
            if ($mode === 'block' && $stop === null) {
                $stop = ['name' => $f['name'], 'signature' => $res['signature']];
            }
        }

        return $stop;
    }

    private function record(Request $r, string $endpoint, string $name, string $what, bool $stopped): void
    {
        $ip = $r->via($this->host);
        $this->host->events()->log($ip, $r->remote(), $endpoint, [
            'score' => $endpoint === self::ENDPOINT ? 100 : 0,
            'verdict' => $endpoint === self::ENDPOINT ? ($stopped ? 'bot' : 'doubtful') : 'error',
            'reasons' => [substr('clam_' . preg_replace('/[^A-Za-z0-9._-]+/', '_', $what), 0, 120)],
        ], substr($r->userAgent, 0, 255), [
            'username' => '',
            'email' => '',
            'role' => '',
            'referer' => substr($r->path . ($r->query !== '' ? '?' . $r->query : ''), 0, 200),
            'file' => $name,
            'signature' => $what,
        ]);
    }
}
