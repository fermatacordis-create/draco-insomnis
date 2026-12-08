<?php

declare(strict_types=1);

namespace DracoInsomnis\Server;

use DracoInsomnis\Core\TestProbe;

/**
 * Root's half of the web set-up (docs/adr/0014): "draco wizard run", by a systemd path unit as soon
 * as a request appears and by a timer every minute. It reads the requests the sites' PHP users left in
 * their own state folders, checks every one of them again, writes the site's [site:<host>] section of
 * draco.ini, puts the key's fingerprint next to the ticket, deletes tickets and keys that are done or
 * expired, and sends the mail the set-up queued.
 *
 * Nothing in a request is trusted: the folder must belong to the user it is named after, the request
 * must carry that folder's signature, the ticket must still be there and signed, only the set-up's
 * keys and values are written, and a host stays with the PHP user that set it up first.
 */
final class WizardRoot
{
    public const SITES = 'wizard-sites.json';
    /** After success the page has this long to show «Done» before root deletes the ticket itself. */
    public const SHOW = 120;

    /**
     * @param callable|null $probe fn (ServerHost $host, string $url): string, the test after applying
     * @return array{applied: int, failed: int, swept: int}
     */
    public static function run(string $base, int $now, ?callable $probe = null, bool $flushMail = true): array
    {
        $base = rtrim($base, '/');
        $count = ['applied' => 0, 'failed' => 0, 'swept' => 0];
        foreach (glob($base . '/u*', GLOB_ONLYDIR) ?: [] as $udir) {
            $uid = substr(basename($udir), 1);
            $wdir = $udir . '/wizard';
            // u<uid> must belong to that uid: the state folder lets anyone make a folder in it.
            if (!ctype_digit($uid) || is_link($udir) || (int) @fileowner($udir) !== (int) $uid || !is_dir($wdir) || is_link($wdir)) {
                continue;
            }
            $secret = trim((string) @file_get_contents($udir . '/secret'));
            foreach (glob($wdir . '/req-*.json') ?: [] as $file) {
                $raw = is_file($file) && !is_link($file) && (int) @filesize($file) < 65536 ? (string) @file_get_contents($file) : '';
                @unlink($file);
                $req = json_decode($raw, true);
                if (!is_array($req) || preg_match('/^[a-f0-9]{64}$/', $secret) !== 1 || !hash_equals(Wizard::mac($req, $secret), (string) ($req['mac'] ?? ''))) {
                    continue;
                }
                if (($req['kind'] ?? '') === 'apply' && preg_match('/^[a-f0-9]{24}$/', (string) ($req['id'] ?? '')) === 1) {
                    $error = self::apply($base, (int) $uid, $udir, $req, $now, $probe, $test);
                    $status = $error === '' ? ['ok' => true, 'test' => $test, 'at' => $now, 'delete_at' => $now + self::SHOW] : ['ok' => false, 'message' => $error, 'at' => $now];
                    self::write($wdir . '/' . $req['id'] . '.status.json', (string) json_encode($status, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
                    self::log($base, $now, (string) $req['host'], 'u' . $uid, $error === '' ? 'applied (test: ' . $test . ')' : 'refused: ' . $error);
                    $count[$error === '' ? 'applied' : 'failed']++;
                }
            }
            $count['swept'] += self::sweep($base, $wdir, $now);
        }
        if ($flushMail) {
            Mailer::flush($base);
        }

        return $count;
    }

    /**
     * Checks one request again and applies it. '' when done, else why not (shown on the page).
     *
     * @param array<string, mixed> $req
     */
    private static function apply(string $base, int $uid, string $udir, array $req, int $now, ?callable $probe, ?string &$test): string
    {
        $test = '';
        $host = (string) ($req['host'] ?? '');
        $script = (string) ($req['script'] ?? '');
        if (preg_match('/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/', $host) !== 1) {
            return 'bad host name';
        }
        if (preg_match(WizardFiles::TICKET, basename($script)) !== 1 || !WizardFiles::ticketValid((string) WizardFiles::read($script))) {
            return 'the set-up file is no longer there';
        }
        $dir = dirname($script);
        $in = is_array($req['settings'] ?? null) ? $req['settings'] : [];
        $set = [];
        foreach (Wizard::KEYS as $key) {
            $value = trim((string) ($in[$key] ?? ''));
            $ok = match ($key) {
                'waf_mode', 'pace_mode' => in_array($value, ['off', 'log', 'block'], true),
                'headers', 'hsts' => in_array($value, ['0', '1'], true),
                'lang' => in_array($value, ['en', 'es'], true),
                'admin_ips' => count(Config::list($value)) <= 50 && array_filter(Config::list($value), static fn (string $ip): bool => !Wizard::ipOrRange($ip)) === [],
                'notify' => self::threeAddresses($value),
            };
            if (!$ok) {
                return 'bad value for ' . $key;
            }
            $set[$key] = $value;
        }
        $hash = (string) ($req['hash'] ?? '');
        if (preg_match('/^(\$argon2id\$[A-Za-z0-9$=,+\/.]{20,200}|hmac-sha256:[a-f0-9]{64})$/', $hash) !== 1) {
            return 'bad key fingerprint';
        }
        $sites = self::sites($base);
        $known = $sites[$host] ?? null;
        if (is_array($known) && (int) ($known['uid'] ?? -1) !== $uid) {
            return 'another PHP user of this server set up ' . $host . ' (sudo draco wizard forget ' . $host . ')';
        }
        if (is_array($known) && ($known['dir'] ?? '') !== $dir && is_file($known['dir'] . '/' . WizardFiles::FINGERPRINT)) {
            return $host . ' already has a key in another folder: ' . $known['dir'];
        }
        foreach ($set as $key => $value) {
            if (!Config::set($key, $value, $host)) {
                return 'could not write ' . Config::file();
            }
        }
        if (!self::putFingerprint($dir, WizardFiles::fingerprintFile($host, $hash))) {
            return 'could not write ' . WizardFiles::FINGERPRINT . ' in ' . $dir;
        }
        $sites[$host] = ['uid' => $uid, 'dir' => $dir, 'hash' => $hash, 'at' => $now];
        self::saveSites($base, $sites);
        $result = $probe !== null ? (string) $probe(new ServerHost(Config::forHost($host), $udir), 'https://' . $host . '/')
            : explode('|', TestProbe::run(new ServerHost(Config::forHost($host), $udir), 'https://' . $host . '/', $now))[0];
        $test = in_array($result, ['error', 'unseen', 'none', 'off', ''], true) ? 'unknown' : 'ok';

        return '';
    }

    private static function threeAddresses(string $value): bool
    {
        $list = array_map('strtolower', Config::list($value));
        if (count($list) !== 3 || count(array_unique($list)) !== 3) {
            return false;
        }
        foreach ($list as $a) {
            if (filter_var($a, FILTER_VALIDATE_EMAIL) === false) {
                return false;
            }
        }

        return true;
    }

    /**
     * Next to the ticket, owned by that folder's owner and readable by the web. Written aside with a
     * name nobody can have prepared and renamed over: a link left there is replaced, never followed.
     */
    private static function putFingerprint(string $dir, string $content): bool
    {
        if (!is_dir($dir) || is_link($dir)) {
            return false;
        }
        $tmp = $dir . '/.draco-huella.' . bin2hex(random_bytes(8)) . '.tmp';
        $h = @fopen($tmp, 'x');
        if ($h === false) {
            return false;
        }
        $ok = fwrite($h, $content) === strlen($content);
        fclose($h);
        @chmod($tmp, 0644);
        if (function_exists('posix_geteuid') && posix_geteuid() === 0) {
            @chown($tmp, (int) fileowner($dir));
            @chgrp($tmp, (int) filegroup($dir));
        }
        if (!$ok || !@rename($tmp, $dir . '/' . WizardFiles::FINGERPRINT)) {
            @unlink($tmp);

            return false;
        }

        return true;
    }

    /**
     * Tickets that are done, closed or expired go, with the key next to them; then their state.
     * Returns how many states were cleared.
     */
    private static function sweep(string $base, string $wdir, int $now): int
    {
        $n = 0;
        // Folders with a set-up still open: the key there is that one's, whatever older state is cleared.
        $open = [];
        foreach (glob($wdir . '/*.json') ?: [] as $file) {
            $s = preg_match('/^[a-f0-9]{24}\.json$/', basename($file)) === 1 ? json_decode((string) @file_get_contents($file), true) : null;
            if (is_array($s) && empty($s['closed']) && $now - (int) ($s['created'] ?? 0) <= Wizard::MAX && $now - (int) ($s['last'] ?? 0) <= Wizard::IDLE) {
                $open[dirname((string) ($s['script'] ?? ''))] = true;
            }
        }
        foreach (glob($wdir . '/*.json') ?: [] as $file) {
            if (preg_match('/^([a-f0-9]{24})\.json$/', basename($file), $m) !== 1) {
                continue;
            }
            $s = json_decode((string) @file_get_contents($file), true);
            if (!is_array($s)) {
                continue;
            }
            $status = json_decode((string) @file_get_contents($wdir . '/' . $m[1] . '.status.json'), true);
            $shown = is_array($status) && ($status['ok'] ?? false) === true && $now >= (int) ($status['delete_at'] ?? PHP_INT_MAX);
            $expired = $now - (int) ($s['created'] ?? 0) > Wizard::MAX || $now - (int) ($s['last'] ?? 0) > Wizard::IDLE;
            if (empty($s['closed']) && !$shown && !$expired) {
                continue;
            }
            $script = (string) ($s['script'] ?? '');
            if (preg_match(WizardFiles::TICKET, basename($script)) === 1 && is_file($script) && !is_link($script)) {
                @unlink($script);
            }
            // The key goes only if it was there while this set-up was in use: one uploaded later is for
            // the next set-up, which may not be open yet.
            $key = dirname($script) . '/' . WizardFiles::KEY;
            if (!isset($open[dirname($script)]) && (int) @filectime($key) < (int) ($s['last'] ?? 0) && WizardFiles::keyIn((string) WizardFiles::read($key)) !== '') {
                @unlink($key);
            }
            if (is_file($script)) {
                continue; // Not gone: the state stays, so that ticket keeps answering 404.
            }
            foreach (['.json', '.lock', '.status.json'] as $end) {
                @unlink($wdir . '/' . $m[1] . $end);
            }
            self::log($base, $now, (string) ($s['host'] ?? ''), basename(dirname($wdir)), !empty($s['closed']) || $shown ? 'files removed' : 'expired, files removed');
            $n++;
        }

        return $n;
    }

    /** @return array<string, array<string, mixed>> host => {uid, dir, hash, at} */
    public static function sites(string $base): array
    {
        $s = json_decode((string) @file_get_contents(rtrim($base, '/') . '/' . self::SITES), true);

        return is_array($s) ? $s : [];
    }

    /** @param array<string, array<string, mixed>> $sites */
    public static function saveSites(string $base, array $sites): void
    {
        ksort($sites);
        $file = rtrim($base, '/') . '/' . self::SITES;
        $tmp = $file . '.' . bin2hex(random_bytes(4));
        $old = umask(0077);
        @file_put_contents($tmp, (string) json_encode($sites, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
        umask($old);
        @rename($tmp, $file);
    }

    /** Into a PHP user's folder, as that user's file (0600). */
    private static function write(string $file, string $content): void
    {
        $tmp = $file . '.' . bin2hex(random_bytes(4));
        if (@file_put_contents($tmp, $content) !== false) {
            Store::own($tmp);
            @rename($tmp, $file);
        }
    }

    private static function log(string $base, int $now, string $host, string $user, string $what): void
    {
        $file = $base . '/wizard.log';
        @file_put_contents($file, gmdate('Y-m-d H:i:s', $now) . ' UTC ' . $host . ' ' . $user . ' ' . $what . "\n", FILE_APPEND | LOCK_EX);
        @chmod($file, 0600);
    }
}
