<?php

declare(strict_types=1);

namespace DracoInsomnis\Core;

/**
 * A client for clamd, the ClamAV daemon (docs/adr/0008). Files are streamed to it (INSTREAM), so clamd
 * needs no permission on the sites' folders and the same code works for a PHP-FPM worker, the "draco"
 * command run as root, or clamd in another container. Nothing leaves the server.
 *
 * clamd must already run here: Draco never installs it. On shared hosting there is none, and every call
 * says so ('error' / 'no clamd') instead of failing. A request never waits more than the time given.
 */
// phpcs:disable WordPress.WP.AlternativeFunctions -- a socket to clamd and the file streamed to it: WP_Filesystem has no sockets, and this engine runs outside WordPress too.
final class Clam
{
    public const CLEAN = 'clean';
    public const INFECTED = 'infected';
    public const SKIPPED = 'skipped';
    public const ERROR = 'error';

    /** Where the packages put the socket: Debian/Ubuntu, then RHEL/Fedora, then the TCP default. */
    public const SOCKETS = [
        '/var/run/clamav/clamd.ctl',
        '/run/clamav/clamd.ctl',
        '/run/clamd.scan/clamd.sock',
        '/var/run/clamd.scan/clamd.sock',
        'tcp://127.0.0.1:3310',
    ];
    /** clamd's own default StreamMaxLength is 25 MB: a larger stream is refused by clamd anyway. */
    public const MAX_BYTES = 25 * 1024 * 1024;
    private const CHUNK = 65536;

    private string $address;

    /**
     * @param string $socket "" = the first of SOCKETS that answers; else a unix socket path ("/run/…",
     *                       "unix:///run/…") or "tcp://host:port" / "host:port"
     */
    public function __construct(string $socket = '', private float $timeout = 10.0, private int $maxBytes = self::MAX_BYTES)
    {
        $this->address = $socket === '' ? self::find() : self::parse($socket);
    }

    /** The address actually used ('' when no clamd was found). */
    public function address(): string
    {
        return $this->address;
    }

    /** A setting as a stream address: unix:///path or tcp://host:port; '' when it is neither. */
    public static function addressOf(string $socket): string
    {
        return self::parse($socket);
    }

    private static function parse(string $socket): string
    {
        $socket = trim($socket);
        if (str_starts_with($socket, 'unix://')) {
            $socket = substr($socket, 7);
        }
        if (str_starts_with($socket, '/')) {
            return 'unix://' . $socket;
        }
        if (str_starts_with($socket, 'tcp://')) {
            $socket = substr($socket, 6);
        }

        return preg_match('/^[A-Za-z0-9.\-]+:\d{1,5}$/', $socket) === 1 || preg_match('/^\[[0-9a-fA-F:]+\]:\d{1,5}$/', $socket) === 1 ? 'tcp://' . $socket : '';
    }

    /** The first known socket that exists (unix) or accepts a connection (TCP, half a second). */
    private static function find(): string
    {
        foreach (self::SOCKETS as $s) {
            if (str_starts_with($s, '/')) {
                if (@file_exists($s)) {
                    return 'unix://' . $s;
                }
                continue;
            }
            $fh = @stream_socket_client($s, $errno, $error, 0.5);
            if (is_resource($fh)) {
                fclose($fh);

                return $s;
            }
        }

        return '';
    }

    /** @return resource|null */
    private function open()
    {
        if ($this->address === '') {
            return null;
        }
        $fh = @stream_socket_client($this->address, $errno, $error, min(2.0, $this->timeout));
        if (!is_resource($fh)) {
            return null;
        }
        $secs = (int) $this->timeout;
        stream_set_timeout($fh, $secs, (int) (($this->timeout - $secs) * 1e6));

        return $fh;
    }

    /** One short command ("PING", "VERSION"): its answer, or '' when clamd does not answer. */
    public function command(string $cmd): string
    {
        $fh = $this->open();
        if ($fh === null) {
            return '';
        }
        @fwrite($fh, 'z' . $cmd . "\0");
        $answer = self::readAnswer($fh);
        fclose($fh);

        return $answer;
    }

    public function ping(): bool
    {
        return $this->command('PING') === 'PONG';
    }

    /**
     * "ClamAV 1.4.3/27843/Mon Nov 30 08:23:01 2026": engine, signature version and their date.
     * clamd 1.5 can switch VERSION off (EnableVersionCommand, off in Ubuntu's clamd.conf): it answers
     * "COMMAND UNAVAILABLE", and VERSIONCOMMANDS, which is always there, gives the same before a "|".
     *
     * @return array{engine: string, signatures: string, date: int}|null
     */
    public function version(): ?array
    {
        $v = $this->command('VERSION');
        if (!str_starts_with($v, 'ClamAV ')) {
            $v = trim(explode('|', $this->command('VERSIONCOMMANDS'), 2)[0]);
        }

        return self::parseVersion($v);
    }

    /** @return array{engine: string, signatures: string, date: int}|null */
    public static function parseVersion(string $v): ?array
    {
        if (!preg_match('~^ClamAV ([^/]+)(?:/(\d+)/(.+))?$~', trim($v), $m)) {
            return null;
        }
        // Without the weekday: strtotime() would move a date to the next day of that name if they disagree.
        $date = isset($m[3]) ? strtotime((string) preg_replace('/^[A-Za-z]{3}\s+/', '', trim($m[3])) . ' UTC') : false;

        return ['engine' => $m[1], 'signatures' => $m[2] ?? '', 'date' => $date === false ? 0 : $date];
    }

    /**
     * Scans one file by streaming it to clamd.
     *
     * @return array{status: string, signature: string, detail: string}
     */
    public function scanFile(string $path): array
    {
        if (!is_file($path) || is_link($path)) {
            return self::result(self::SKIPPED, '', 'not a regular file');
        }
        $size = (int) @filesize($path);
        if ($size > $this->maxBytes) {
            return self::result(self::SKIPPED, '', 'larger than ' . intdiv($this->maxBytes, 1048576) . ' MB');
        }
        $in = @fopen($path, 'rb');
        if ($in === false) {
            return self::result(self::ERROR, '', 'unreadable');
        }
        try {
            return $this->stream($in);
        } finally {
            fclose($in);
        }
    }

    /**
     * Scans a string (tests, small payloads).
     *
     * @return array{status: string, signature: string, detail: string}
     */
    public function scanString(string $data): array
    {
        $in = fopen('php://memory', 'r+b');
        fwrite($in, $data);
        rewind($in);
        try {
            return $this->stream($in);
        } finally {
            fclose($in);
        }
    }

    /**
     * @param resource $in
     * @return array{status: string, signature: string, detail: string}
     */
    private function stream($in): array
    {
        $fh = $this->open();
        if ($fh === null) {
            return self::result(self::ERROR, '', $this->address === '' ? 'no clamd' : 'clamd does not answer');
        }
        try {
            if (@fwrite($fh, "zINSTREAM\0") === false) {
                return self::result(self::ERROR, '', 'clamd closed the connection');
            }
            while (!feof($in)) {
                $chunk = (string) fread($in, self::CHUNK);
                if ($chunk === '') {
                    break;
                }
                if (@fwrite($fh, pack('N', strlen($chunk)) . $chunk) === false) {
                    // clamd stops reading when the stream is over its limit; its answer says why.
                    break;
                }
            }
            @fwrite($fh, pack('N', 0));

            return self::verdict(self::readAnswer($fh));
        } finally {
            fclose($fh);
        }
    }

    /**
     * clamd's answer to INSTREAM: "stream: OK", "stream: <name> FOUND" or "<reason> ERROR".
     *
     * @return array{status: string, signature: string, detail: string}
     */
    public static function verdict(string $answer): array
    {
        $answer = trim($answer);
        if ($answer === 'stream: OK') {
            return self::result(self::CLEAN, '', '');
        }
        if (preg_match('/^stream: (.+) FOUND$/', $answer, $m)) {
            return self::result(self::INFECTED, substr($m[1], 0, 120), '');
        }
        if ($answer === '') {
            return self::result(self::ERROR, '', 'no answer in time');
        }

        return self::result(str_contains($answer, 'size limit') ? self::SKIPPED : self::ERROR, '', substr(preg_replace('/\s*ERROR$/', '', $answer) ?? $answer, 0, 120));
    }

    /** @param resource $fh */
    private static function readAnswer($fh): string
    {
        $out = '';
        while (!feof($fh) && strlen($out) < 4096) {
            $c = fread($fh, 1024);
            if ($c === false || $c === '') {
                $meta = stream_get_meta_data($fh);
                if ($meta['timed_out']) {
                    return '';
                }
                if ($c === false) {
                    break;
                }
                continue;
            }
            $out .= $c;
            if (str_contains($out, "\0")) {
                break;
            }
        }

        return rtrim(strstr($out, "\0", true) !== false ? (string) strstr($out, "\0", true) : $out, "\n");
    }

    /** @return array{status: string, signature: string, detail: string} */
    private static function result(string $status, string $signature, string $detail): array
    {
        return ['status' => $status, 'signature' => $signature, 'detail' => $detail];
    }
}
