<?php

declare(strict_types=1);

namespace DracoInsomnis\Server;

use DracoInsomnis\Core\Abuse;
use DracoInsomnis\Core\AbuseLookup;
use DracoInsomnis\Core\Clam;
use DracoInsomnis\Core\Geo;
use DracoInsomnis\Core\GeoUpdate;
use DracoInsomnis\Core\Summary;
use DracoInsomnis\Core\TestProbe;

/**
 * The "draco" command. Each PHP user that runs sites has its own state folder (u<uid>); commands
 * that act on one take --user=<name> (or the only folder there is).
 */
final class Cli
{
    private const PHP_INI = 'draco-insomnis.ini';

    /** @var array<string, string> */
    private array $opt = [];
    /** @var list<string> */
    private array $args = [];

    /** @param list<string> $argv */
    public static function main(array $argv): int
    {
        $cli = new self();
        foreach (array_slice($argv, 1) as $a) {
            if (preg_match('/^--([a-z-]+)(?:=(.*))?$/', $a, $m)) {
                $cli->opt[$m[1]] = $m[2] ?? '1';
            } else {
                $cli->args[] = $a;
            }
        }
        $cmd = array_shift($cli->args) ?? 'help';
        try {
            return match ($cmd) {
                'status' => $cli->status(),
                'enable' => $cli->enable(true),
                'disable' => $cli->enable(false),
                'set' => $cli->set(),
                'get' => $cli->get(),
                'events' => $cli->events(),
                'evidence' => $cli->evidence(),
                'blocks' => $cli->blocks(),
                'block' => $cli->block(),
                'unblock' => $cli->unblock(),
                'reviews' => $cli->reviews(),
                'test' => $cli->test(),
                'cleanup' => $cli->cleanup(),
                'geo-update' => $cli->geoUpdate(),
                'crowdsec' => $cli->crowdsec(),
                'report' => $cli->report(),
                'audit' => $cli->audit(),
                'clam' => $cli->clam(),
                'scan' => $cli->scan(),
                'mail' => $cli->mail(),
                'wizard' => $cli->wizard(),
                'version' => $cli->out(DRACO_SERVER_VERSION),
                default => $cli->help(),
            };
        } catch (\Throwable $e) {
            fwrite(STDERR, 'draco: ' . $e->getMessage() . "\n");

            return 1;
        }
    }

    /** The web set-up (docs/adr/0014). */
    private function wizard(): int
    {
        $do = $this->args[0] ?? '';
        $root = !function_exists('posix_geteuid') || posix_geteuid() === 0;
        if ($do === 'run') {
            if (!$root) {
                return $this->fail('Run it as root: it writes draco.ini.');
            }
            $c = WizardRoot::run($this->base(), time());

            return $this->out("Applied {$c['applied']}, refused {$c['failed']}, cleared {$c['swept']}.");
        }
        if ($do === 'forget') {
            $site = strtolower($this->args[1] ?? '');
            $sites = WizardRoot::sites($this->base());
            if (!isset($sites[$site])) {
                return $this->fail("$site was not set up with the web set-up.");
            }
            $dir = (string) $sites[$site]['dir'];
            unset($sites[$site]);
            WizardRoot::saveSites($this->base(), $sites);
            $print = $dir . '/' . WizardFiles::FINGERPRINT;
            if (is_file($print) && WizardFiles::hashIn((string) WizardFiles::read($print)) !== '') {
                @unlink($print);
            }

            return $this->out("Forgotten: the next set-up of $site starts afresh, with a new key. Its settings in draco.ini stay.");
        }
        $sites = WizardRoot::sites($this->base());
        echo $sites === [] ? "No site set up with the web set-up.\n" : '';
        foreach ($sites as $site => $s) {
            $user = function_exists('posix_getpwuid') ? ((posix_getpwuid((int) $s['uid']) ?: [])['name'] ?? $s['uid']) : $s['uid'];
            echo $site, '  user ', $user, '  key in ', $s['dir'], '  since ', gmdate('Y-m-d H:i', (int) $s['at']), " UTC\n";
        }
        foreach (glob($this->base() . '/u*/wizard/*.json') ?: [] as $f) {
            if (preg_match('/^[a-f0-9]{24}\.json$/', basename($f)) === 1) {
                $s = json_decode((string) @file_get_contents($f), true);
                if (is_array($s) && empty($s['closed'])) {
                    echo 'Open: ', $s['host'] ?? '?', ' (', $s['step'] ?? '?', ') ', $s['script'] ?? '', "\n";
                }
            }
        }

        return 0;
    }

    private function out(string $text): int
    {
        echo $text, "\n";

        return 0;
    }

    private function fail(string $text): int
    {
        fwrite(STDERR, $text . "\n");

        return 1;
    }

    private function help(): int
    {
        return $this->out(<<<TXT
            Draco Insomnis Server {$this->version()} — a firewall before every PHP site on this server.

              draco status                      What is on, and what was stopped in 7 days, per PHP user
              draco enable | disable            Load Draco in every PHP (FPM, Apache) and reload it
              draco set <key> <value> [--site=example.com]   Change a setting in /etc/draco-insomnis/draco.ini
              draco get [key] [--site=example.com]
              draco events [n]                  Last attempts      draco evidence <ip>   Everything from one address
              draco blocks                      Blocks in force    draco block <ip|range> [7|15|30|90|0] [reason]
              draco unblock <id>
              draco reviews [<id> --approve=1|7|30|0 | --deny | --attacker]
              draco test <url>                  Sends a harmless attack-shaped request and says what happened
              draco cleanup                     Old evidence out; country list refreshed (daily timer)
              draco geo-update                  Downloads the country list (DB-IP Lite, CC BY 4.0)
              draco crowdsec [sync]             CrowdSec bans copied in, Draco's attacks shared (see draco.ini)
              draco report <ip> [--to=addr] [--send]   Abuse report to the network: draft first, sent only with --send
              draco audit <https://your-site> --mine [--json]   Asks your own site for files that must never be public
              draco clam                        ClamAV: is clamd there, how old its signatures are, what uploads it stopped
              draco scan <folder|file> [--json] [--max-mb=25]   Every file through clamd; exit 1 if something is found
              draco mail [password | test <address> | flush]   Mail through your mailbox (smtp_* in draco.ini)
              draco wizard [run | forget <host>]   The web set-up: sites set up with it, open ones; run = apply and clean (timer)

            Options: --user=<php user> picks whose evidence (default: the only one there is).
            TXT);
    }

    private function version(): string
    {
        return defined('DRACO_SERVER_VERSION') ? DRACO_SERVER_VERSION : '?';
    }

    private function base(): string
    {
        return Config::stateDir(Config::forHost(''));
    }

    /** @return array<string, string> folder => user name */
    private function dirs(): array
    {
        $out = [];
        foreach (glob($this->base() . '/u*', GLOB_ONLYDIR) ?: [] as $dir) {
            $uid = (int) substr(basename($dir), 1);
            $name = function_exists('posix_getpwuid') ? ((posix_getpwuid($uid) ?: [])['name'] ?? (string) $uid) : (string) $uid;
            $out[$dir] = $name;
        }

        return $out;
    }

    private function host(string $site = ''): ServerHost
    {
        $dirs = $this->dirs();
        $want = $this->opt['user'] ?? '';
        if ($want !== '') {
            $dir = array_search($want, $dirs, true);
            if ($dir === false && is_dir($this->base() . '/u' . $want)) {
                $dir = $this->base() . '/u' . $want;
            }
            if ($dir === false) {
                throw new \RuntimeException("No evidence yet for PHP user $want (it appears after the first request Draco sees).");
            }
        } elseif (count($dirs) === 1) {
            $dir = (string) array_key_first($dirs);
        } elseif ($dirs === []) {
            throw new \RuntimeException('No evidence yet: Draco has not seen any web request (is it enabled? draco status).');
        } else {
            throw new \RuntimeException('Several PHP users: say which with --user=' . implode('|', $dirs));
        }

        return new ServerHost(Config::forHost($site), $dir);
    }

    private function status(): int
    {
        $s = Config::forHost('');
        $loaded = $this->phpIniFiles(true);
        echo 'Draco Insomnis Server ', $this->version(), "\n";
        echo 'Loaded in: ', $loaded === [] ? 'nowhere (draco enable)' : implode(', ', $loaded), "\n";
        echo 'Settings: ', Config::file(), (is_readable(Config::file()) ? '' : ' (missing: defaults)'), "\n";
        printf("Firewall: %s · pace limit: %s · country filter: %s · headers: %s\n", $s['waf_mode'], $s['pace_mode'], $s['geo_mode'], $s['headers'] === '1' ? 'on' : 'off');
        echo 'Uploads through ClamAV: ', $s['clam_mode'], $s['clam_mode'] === 'off' ? '' : ' (' . $this->clamState($s['clam_socket']) . ')', "\n";
        $built = Geo::built((new ServerHost($s, $this->base()))->setting('geo_file'));
        echo 'Country list: ', $built === '' ? 'not downloaded' : $built, "\n";
        foreach ($this->dirs() as $dir => $user) {
            $store = (new ServerHost($s, $dir))->store();
            $sum = Summary::waf($store->wafRows(7 * 86400));
            $pending = count(array_filter($store->reviews(200), static fn ($r) => $r['verdict'] === 'pending'));
            $top = implode(', ', array_map(static fn ($ip, $n) => "$ip ($n)", array_keys($sum['ips']), $sum['ips']));
            printf("  %-14s 7 days: %d attacks seen, %d stopped · %d blocks · %d reviews pending%s\n",
                $user, $sum['total'], $sum['blocked'], count($store->activeBlocks()), $pending, $top === '' ? '' : ' · most: ' . $top);
        }

        return 0;
    }

    /** conf.d folders of every PHP that serves web requests. @return list<string> */
    private function confDirs(): array
    {
        $dirs = [];
        foreach (glob('/etc/php/*/{fpm,apache2,cgi}/conf.d', GLOB_ONLYDIR | GLOB_BRACE) ?: [] as $d) {
            $dirs[] = $d;
        }
        // Official Docker images of PHP (and WordPress, Drupal, Joomla, MediaWiki… built on them).
        // The Docker volume mode: the app reads /opt/draco/conf.d through PHP_INI_SCAN_DIR.
        if (is_dir(Config::bundle() . '/conf.d')) {
            $dirs[] = Config::bundle() . '/conf.d';
        }
        $docker = getenv('PHP_INI_DIR');
        if (is_string($docker) && $docker !== '' && is_dir($docker . '/conf.d')) {
            $dirs[] = $docker . '/conf.d';
        }
        foreach (['/etc/php.d', '/etc/opt/remi/*/php.d'] as $pattern) {
            foreach (glob($pattern, GLOB_ONLYDIR) ?: [] as $d) {
                $dirs[] = $d;
            }
        }

        return $dirs;
    }

    /** @return list<string> */
    private function phpIniFiles(bool $existing): array
    {
        $out = [];
        foreach ($this->confDirs() as $d) {
            $f = $d . '/99-' . self::PHP_INI;
            if (!$existing || is_file($f)) {
                $out[] = $f;
            }
        }

        return $out;
    }

    private function enable(bool $on): int
    {
        $guard = dirname(__DIR__) . '/guard.php';
        $files = $this->phpIniFiles(!$on);
        if ($files === []) {
            return $on ? $this->fail('No PHP for the web found (/etc/php/*/fpm, apache2 or cgi). Add to php.ini by hand: auto_prepend_file = ' . $guard) : $this->out('Draco was not loaded anywhere.');
        }
        foreach ($files as $f) {
            if ($on) {
                file_put_contents($f, "; Draco Insomnis Server (draco disable removes this file)\nauto_prepend_file = " . $guard . "\n");
            } else {
                @unlink($f);
            }
            echo ($on ? 'loaded: ' : 'removed: '), $f, "\n";
        }
        $base = $this->base();
        if ($on && !is_dir($base)) {
            mkdir($base, 0755, true);
        }
        // Each PHP user makes its own folder inside, like /tmp: sticky and writable by all.
        if ($on) {
            @chmod($base, 01733);
        }
        $this->reload();
        if ($on) {
            echo "Draco is watching. Firewall in \"log\" until you decide: draco set waf_mode block\n";
            echo "A site that sets its own auto_prepend_file (.user.ini, e.g. another firewall) replaces Draco there.\n";
        }

        return 0;
    }

    private function reload(): void
    {
        if (!is_dir('/run/systemd/system')) {
            // A container: PHP-FPM or Apache is usually process 1.
            $one = (string) @file_get_contents('/proc/1/cmdline');
            if (str_contains($one, 'php-fpm')) {
                exec('kill -USR2 1 2>&1', $o, $code);
                echo $code === 0 ? "reloaded: php-fpm\n" : "Reload PHP-FPM yourself (kill -USR2 1).\n";
            } elseif (str_contains($one, 'apache2') || str_contains($one, 'httpd')) {
                exec('apachectl -k graceful 2>&1', $o, $code);
                echo $code === 0 ? "reloaded: apache\n" : "Reload Apache yourself (apachectl -k graceful).\n";
            } else {
                echo "Reload PHP-FPM and Apache yourself for it to take effect.\n";
            }

            return;
        }
        $units = [];
        exec('systemctl list-units --type=service --state=running --no-legend --plain 2>/dev/null', $lines);
        foreach ($lines as $line) {
            $unit = strtok($line, ' ');
            if (is_string($unit) && preg_match('/^(php[0-9.]*-fpm|php-fpm|apache2|httpd)\.service$/', $unit)) {
                $units[] = $unit;
            }
        }
        foreach ($units as $unit) {
            exec('systemctl reload ' . escapeshellarg($unit) . ' 2>&1', $o, $code);
            echo 'reloaded: ', $unit, $code === 0 ? '' : ' (failed: reload it yourself)', "\n";
        }
    }

    private function set(): int
    {
        [$key, $value] = array_pad($this->args, 2, null);
        if ($key === null || $value === null) {
            return $this->fail('draco set <key> <value> [--site=example.com]');
        }
        if (!array_key_exists($key, Config::DEFAULTS)) {
            return $this->fail("Unknown setting $key. Known: " . implode(', ', array_keys(Config::DEFAULTS)));
        }
        if (in_array($key, ['waf_mode', 'pace_mode'], true) && !in_array($value, ['off', 'log', 'block'], true)) {
            return $this->fail("$key is off, log or block");
        }
        if (!Config::set($key, $value, $this->opt['site'] ?? '')) {
            return $this->fail('Could not write ' . Config::file() . ' (run with sudo).');
        }
        if ($key === 'geo_mode' && $value !== 'off') {
            $this->geoUpdate();
        }

        return $this->out("$key = $value" . (isset($this->opt['site']) ? ' for ' . $this->opt['site'] : '') . ' (applies to the next request)');
    }

    private function get(): int
    {
        $s = Config::forHost($this->opt['site'] ?? '');
        $key = $this->args[0] ?? null;
        if ($key !== null) {
            return $this->out($s[$key] ?? '');
        }
        foreach ($s as $k => $v) {
            echo $k, ' = ', $v, "\n";
        }

        return 0;
    }

    /** @param list<array<string, mixed>> $rows @param list<string> $cols */
    private function table(array $rows, array $cols): void
    {
        foreach ($rows as $r) {
            $cells = [];
            foreach ($cols as $c) {
                $v = $r[$c] ?? '';
                if (in_array($c, ['created_at', 'until_at'], true)) {
                    $v = (int) $v >= \DracoInsomnis\Core\Blocklist::FOREVER_TS ? 'forever' : gmdate('Y-m-d H:i', (int) $v);
                }
                $cells[] = (string) $v;
            }
            echo implode("\t", $cells), "\n";
        }
    }

    private function events(): int
    {
        $this->table(array_reverse($this->host()->store()->recent((int) ($this->args[0] ?? 30))), ['id', 'created_at', 'ip', 'host', 'endpoint', 'verdict', 'reasons']);

        return 0;
    }

    private function evidence(): int
    {
        $ip = $this->args[0] ?? '';
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return $this->fail('draco evidence <ip>');
        }
        $this->table($this->host()->store()->byIp($ip), ['created_at', 'ip', 'remote_addr', 'host', 'endpoint', 'verdict', 'reasons', 'user_agent', 'fields']);

        return 0;
    }

    private function blocks(): int
    {
        $this->table($this->host()->store()->activeBlocks(), ['id', 'kind', 'value', 'until_at', 'reason']);

        return 0;
    }

    private function block(): int
    {
        [$value, $days, $reason] = array_pad($this->args, 3, null);
        if ($value === null) {
            return $this->fail('draco block <ip|range> [7|15|30|90|0] [reason]');
        }
        $host = $this->host();
        $kind = str_contains($value, '/') ? 'net' : 'ip';
        $ok = $host->store()->block($kind, $value, (int) ($days ?? 30), (string) ($reason ?? 'By hand'));

        return $ok ? $this->out("Blocked: $value") : $this->fail('Refused: not a valid address, an administrator\'s address, a range wider than /16 (IPv4) or /32 (IPv6), or days not 7, 15, 30, 90 or 0.');
    }

    private function unblock(): int
    {
        return $this->host()->store()->unblock((int) ($this->args[0] ?? 0)) ? $this->out('Removed.') : $this->fail('No block with that ID.');
    }

    private function reviews(): int
    {
        $store = $this->host()->store();
        $id = $this->args[0] ?? null;
        if ($id === null) {
            $rows = $store->reviews(50);
            if ($rows === []) {
                return $this->out('No review requests.');
            }
            foreach ($rows as $r) {
                $f = json_decode((string) $r['fields'], true);
                $f = is_array($f) ? $f : [];
                printf("%d\t%s\t%s\t%s\t%s\t%s\n", $r['id'], gmdate('Y-m-d H:i', (int) $r['created_at']), $r['ip'], $f['email'] ?? '', \DracoInsomnis\Core\Review::cut((string) ($f['referer'] ?? ''), 60), $r['verdict']);
            }

            return $this->out('Decide: draco reviews <id> --approve=1|7|30|0, --deny or --attacker (Draco never writes to them)');
        }
        $row = $store->review((int) $id);
        if ($row === null) {
            return $this->fail('No review request with that ID.');
        }
        $f = json_decode((string) $row['fields'], true);
        $reason = 'Review: ' . (is_array($f) ? (string) ($f['email'] ?? '') : '');
        if (isset($this->opt['approve'])) {
            [$done, $verdict] = [$store->allow((string) $row['ip'], (int) $this->opt['approve'], $reason), 'approved'];
        } elseif (isset($this->opt['attacker'])) {
            [$done, $verdict] = [$store->block('ip', (string) $row['ip'], 90, $reason, true), 'attacker'];
        } elseif (isset($this->opt['deny'])) {
            [$done, $verdict] = [true, 'denied'];
        } else {
            return $this->fail('Say what to do: --approve=1|7|30|0, --deny or --attacker.');
        }
        if (!$done) {
            return $this->fail('It could not be done for that address.');
        }
        $store->setVerdict((int) $row['id'], $verdict);

        return $this->out('Done.');
    }

    private function test(): int
    {
        $url = $this->args[0] ?? '';
        if (!preg_match('#^https?://#', $url)) {
            return $this->fail('draco test <url of a PHP page>');
        }
        $host = $this->host((string) parse_url($url, PHP_URL_HOST));
        [$rule, $mode] = array_pad(explode('|', TestProbe::run($host, $url, time()), 2), 2, '');

        return match (true) {
            $rule === 'off' => $this->fail('The firewall is off for that site: draco set waf_mode log (or block).'),
            $rule === 'error', $rule === 'unseen' => $this->fail("The test did not reach Draco at $url: is it a PHP page, and is Draco enabled (draco status)? With several PHP users, pass --user."),
            $rule === 'upstream' => $this->out('Stopped before PHP, by a firewall in front. Good: two layers.'),
            $rule === 'none' => $this->fail('The test attack was not recognised. Please report it to Draco Insomnis.'),
            default => $this->out($mode === 'block' ? 'Works: a database injection was recognised and blocked (403).' : 'Works: a database injection was recognised. In "log" it is written down but not stopped; draco set waf_mode block when you are ready.'),
        };
    }

    private function cleanup(): int
    {
        $total = 0;
        foreach (array_keys($this->dirs()) as $dir) {
            $total += (new ServerHost(Config::forHost(''), $dir))->store()->cleanup();
        }
        echo "Old rows removed: $total\n";
        $uses = false;
        foreach (Config::load() as $site) {
            $uses = $uses || (($site['geo_mode'] ?? 'off') !== 'off');
        }
        $file = (new ServerHost(Config::forHost(''), $this->base()))->setting('geo_file');
        if ($uses && GeoUpdate::stale($file, time())) {
            $this->geoUpdate();
        }

        return 0;
    }

    /**
     * Abuse report for one address: the network's abuse contact (RDAP) and a draft with the evidence.
     * Printed for review; sent (PHP mail) only with --send, within the limits of Core\Abuse.
     */
    private function report(): int
    {
        $ip = $this->args[0] ?? '';
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return $this->fail('draco report <ip> [--to=abuse@example.net] [--send]');
        }
        $store = $this->host()->store();
        $rows = array_values(array_filter($store->byIp($ip), static fn ($r) => !in_array((string) $r['endpoint'], [Abuse::ENDPOINT, \DracoInsomnis\Core\Review::ENDPOINT], true)));
        if ($rows === []) {
            return $this->fail("No evidence from $ip.");
        }
        foreach ($rows as &$r) {
            $r['created_at'] = gmdate('Y-m-d H:i:s', (int) $r['created_at']);
        }
        unset($r);
        $fetch = static function (string $url): ?string {
            $ch = curl_init($url);
            curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_FOLLOWLOCATION => true, CURLOPT_MAXREDIRS => 5, CURLOPT_TIMEOUT => 15, CURLOPT_USERAGENT => 'Draco-Insomnis', CURLOPT_HTTPHEADER => ['Accept: application/rdap+json']]);
            $b = curl_exec($ch);

            return is_string($b) && (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE) === 200 ? $b : null;
        };
        $contact = AbuseLookup::contact($ip, $fetch);
        $site = (string) ($rows[0]['host'] ?? '') !== '' ? 'https://' . $rows[0]['host'] . '/' : gethostname();
        $draft = Abuse::draft($ip, $rows, (string) $site, $contact);
        $to = (string) ($this->opt['to'] ?? $contact['email']);
        $sent = array_map(static fn ($r) => ['created_at' => gmdate('Y-m-d H:i:s', (int) $r['created_at']), 'ip' => (string) $r['ip']], $store->rows('SELECT created_at, ip FROM events WHERE endpoint = ? ORDER BY id DESC LIMIT 200', [Abuse::ENDPOINT]));
        $refusal = Abuse::refusal($ip, $sent, time());
        echo 'Network: ', $contact['network'] ?: '?', $contact['range'] !== '' ? ' · ' . $contact['range'] : '', $contact['registry'] !== '' ? ' · ' . $contact['registry'] : '', "\n";
        echo 'To: ', $to !== '' ? $to : '(none: ' . $contact['error'] . '; pass --to=)', "\n", 'Subject: ', $draft['subject'], "\n\n", $draft['body'], "\n\n";
        if (!isset($this->opt['send'])) {
            return $this->out('Draft only. Read it, then send it with: draco report ' . $ip . ($to !== '' ? '' : ' --to=abuse@…') . ' --send');
        }
        if ($refusal !== '') {
            return $this->fail("Not sent: $refusal.");
        }
        $reply = (string) Config::forHost('')['notify'];
        if (filter_var($to, FILTER_VALIDATE_EMAIL) === false || filter_var($reply, FILTER_VALIDATE_EMAIL) === false) {
            return $this->fail('Not sent: a valid --to and a "notify" address in draco.ini (replies go there) are needed.');
        }
        $settings = Config::forHost('');
        if (Mailer::configured($settings)) {
            $error = Mailer::send($settings, $to, $draft['subject'], $draft['body'], $reply);
            if ($error !== '') {
                return $this->fail('Not sent: ' . $error . '.');
            }
        } elseif (!@mail($to, $draft['subject'], $draft['body'], ['From' => $reply, 'Reply-To' => $reply, 'Content-Type' => 'text/plain; charset=UTF-8'])) {
            return $this->fail('Not sent: PHP could not hand the e-mail to the mail system.');
        }
        $store->log($ip, $ip, Abuse::ENDPOINT, ['score' => 0, 'verdict' => 'sent', 'reasons' => []], '', ['email' => $to, 'username' => substr($draft['subject'], 0, 150)]);

        return $this->out("Sent to $to.");
    }

    /** draco mail: state; "password" (from the terminal, never shown); "test <address>"; "flush" (the timer). */
    private function mail(): int
    {
        $s = Config::forHost('');
        $do = $this->args[0] ?? '';
        if ($do === 'password') {
            if (function_exists('posix_geteuid') && posix_geteuid() !== 0) {
                return $this->fail('Run it with sudo: the password file is for root only.');
            }
            fwrite(STDOUT, 'Password of ' . ($s['smtp_user'] !== '' ? $s['smtp_user'] : 'the mailbox') . ' (not shown): ');
            $tty = DIRECTORY_SEPARATOR === '/' && function_exists('posix_isatty') && posix_isatty(STDIN);
            if ($tty) {
                shell_exec('stty -echo');
            }
            $password = rtrim((string) fgets(STDIN), "\r\n");
            if ($tty) {
                shell_exec('stty echo');
            }
            echo "\n";
            if ($password === '') {
                return $this->fail('Nothing typed: the password was not changed.');
            }

            return Mailer::savePassword($password) ? $this->out('Saved in ' . Mailer::passwordFile() . ' (root only). Try it: sudo draco mail test you@example.com') : $this->fail('Could not write ' . Mailer::passwordFile() . ' (run with sudo).');
        }
        if ($do === 'test') {
            $to = $this->args[1] ?? '';
            if (filter_var($to, FILTER_VALIDATE_EMAIL) === false) {
                return $this->fail('draco mail test <address>');
            }
            $error = Mailer::send($s, $to, 'Draco Insomnis · mail test', "If you can read this, Draco's mail leaves this server through your mailbox.\n\n— Draco Insomnis");
            Mailer::writeStatus($this->base(), ['at' => time(), 'test' => $error === '' ? 'ok' : 'failed', 'error' => $error]);

            return $error === '' ? $this->out("Sent to $to through {$s['smtp_host']}.") : $this->fail('Not sent: ' . $error . '.');
        }
        if ($do === 'flush') {
            [$sent, $failed, $dropped] = Mailer::flush($this->base());

            return $this->out("Sent $sent, waiting $failed, dropped $dropped.");
        }
        echo 'Mailbox: ', Mailer::configured($s) ? $s['smtp_user'] . ' @ ' . $s['smtp_host'] . ':' . $s['smtp_port'] . ' (' . $s['smtp_secure'] . ')' : "none (PHP's mail())", "\n";
        echo 'Sender: ', Mailer::from($s) !== '' ? Mailer::from($s) : '-', "\n";
        echo 'Password: ', is_file(Mailer::passwordFile()) ? 'saved' : 'not saved', "\n";
        $waiting = Mailer::waiting($this->base());
        echo 'Waiting: ', $waiting === [] ? '0' : implode(', ', array_map(static fn ($u, $n) => "$u $n", array_keys($waiting), $waiting)), "\n";
        $st = Mailer::status($this->base());
        if ($st !== []) {
            echo 'Last: ', gmdate('Y-m-d H:i', (int) ($st['at'] ?? 0)), ' UTC', isset($st['sent']) ? ' · sent ' . $st['sent'] . ', waiting ' . $st['failed'] . ', dropped ' . $st['dropped'] : ' · test ' . ($st['test'] ?? '?'), ($st['error'] ?? '') !== '' ? ' · ' . $st['error'] : '', "\n";
        }

        return 0;
    }

    /** Asks one's own site, from outside, for what must never be public. Only with --mine. */
    private function audit(): int
    {
        $url = $this->args[0] ?? '';
        $parts = parse_url($url);
        if (!is_array($parts) || !in_array($parts['scheme'] ?? '', ['http', 'https'], true) || ($parts['host'] ?? '') === '') {
            return $this->fail('draco audit <https://your-site> --mine [--json]');
        }
        if (!isset($this->opt['mine'])) {
            return $this->fail('Only for your own sites: asking someone else\'s for these files is scanning it. Add --mine to confirm that ' . $parts['host'] . ' is yours.');
        }
        fwrite(STDERR, Audit::WARNING . "\n\n");
        $rows = Audit::run($url, Audit::curl($this->version()));
        $blocked = Audit::blocked($rows);
        if (isset($this->opt['json'])) {
            echo json_encode(['site' => $url, 'checked_at' => gmdate('c'), 'complete' => !$blocked, 'results' => $rows], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), "\n";

            return Audit::failed($rows) ? 1 : ($blocked ? 2 : 0);
        }
        $count = array_count_values(array_column($rows, 'result'));
        foreach ($rows as $r) {
            printf("%-10s %3s  %-52s %s\n", $r['result'], $r['code'] ?: '-', $r['path'], $r['note']);
        }
        echo "\n";
        foreach ([Audit::BLOCKED, Audit::EXPOSED, Audit::RAN, Audit::REVIEW, Audit::ERROR, Audit::PROTECTED, Audit::ABSENT] as $k) {
            if (isset($count[$k])) {
                echo $k, ': ', $count[$k], '  ';
            }
        }
        echo "\n", Audit::failed($rows)
            ? 'EXPOSED: served to anyone. RAN: the code ran (an error is not a refusal). Refuse them in the web server (draco enable, or the rules generator).'
            : 'Nothing served. "absent" is not there but not refused either; "review" needs a look by a person.', "\n";
        if ($blocked) {
            echo 'BLOCKED: the site\'s firewall blocked this address during the audit, so it stopped and the paths after that were not checked. '
                . 'Unblock it in the firewall (Draco: Firewall screen, or draco unblock), let this address through, and run it again.', "\n";
        }

        return Audit::failed($rows) ? 1 : ($blocked ? 2 : 0);
    }

    private function crowdsec(): int
    {
        $s = Config::forHost('');
        $dirs = $this->dirs();
        if (($this->args[0] ?? '') === 'sync') {
            $code = 0;
            foreach (array_keys($dirs) as $dir) {
                $r = CrowdSec::sync(new ServerHost($s, $dir));
                echo $dirs[$dir], ': ', $r['error'] === '' ? '+' . $r['added'] . ' bans, -' . $r['removed'] : 'not synced (' . $r['error'] . ')', "\n";
                $code = $r['error'] === '' ? $code : 1;
            }

            return $dirs === [] ? $this->fail('No evidence folder yet: Draco has not seen any web request.') : $code;
        }
        echo 'Local API: ', $s['crowdsec_lapi_url'] === '' ? 'not set (draco set crowdsec_lapi_url http://127.0.0.1:8080)' : $s['crowdsec_lapi_url'], "\n";
        echo 'Bouncer key: ', $s['crowdsec_api_key'] === '' ? 'not set (cscli bouncers add draco, then draco set crowdsec_api_key …)' : 'set', "\n";
        echo 'Sharing Draco\'s attacks: ', in_array($s['crowdsec_log'], ['1', 'yes', 'on', 'true'], true) ? 'on (events.log in each folder)' : 'off (draco set crowdsec_log 1)', "\n";
        foreach (array_keys($dirs) as $dir) {
            $store = (new ServerHost($s, $dir))->store();
            $n = count($store->rows('SELECT 1 FROM blocks WHERE reason LIKE ? AND until_at > ?', [CrowdSec::REASON . '%', time()]));
            [$at, $what] = array_pad(explode('|', (string) $store->recall('crowdsec_last'), 2), 2, '');
            printf("  %-14s %d CrowdSec bans in force · last sync: %s\n", $dirs[$dir], $n, $at === '' ? 'never' : gmdate('Y-m-d H:i', (int) $at) . ' UTC ' . $what);
        }

        return 0;
    }

    /** One line on clamd: where, which engine, how old the signatures are; or why there is none. */
    private function clamState(string $socket): string
    {
        $clam = new Clam($socket, 5.0);
        if ($clam->address() === '') {
            return 'no clamd found: apt install clamav-daemon, or set clam_socket';
        }
        $v = $clam->version();
        if ($v === null) {
            return $clam->ping() ? 'clamd at ' . $clam->address() . ' answers, but does not say its version' : 'clamd at ' . $clam->address() . ' does not answer';
        }
        $age = $v['date'] > 0 ? intdiv(time() - $v['date'], 86400) : -1;

        if ($v['signatures'] === '') {
            return 'ClamAV ' . $v['engine'] . ' at ' . $clam->address() . ', without the official signatures (only local ones): is freshclam running?';
        }

        return 'ClamAV ' . $v['engine'] . ' at ' . $clam->address() . ', signatures ' . $v['signatures']
            . ($age < 0 ? '' : ' of ' . gmdate('Y-m-d', $v['date']) . ($age > 3 ? ' — ' . $age . ' days old: is freshclam running?' : ''));
    }

    private function clam(): int
    {
        $s = Config::forHost('');
        echo 'Mode: ', $s['clam_mode'], $s['clam_mode'] === 'off' ? ' (draco set clam_mode log, then block)' : '', "\n";
        echo 'clamd: ', $this->clamState($s['clam_socket']), "\n";
        foreach ($this->dirs() as $dir => $user) {
            $store = (new ServerHost($s, $dir))->store();
            $rows = $store->rows('SELECT created_at, ip, verdict, reasons, fields FROM events WHERE endpoint = ? ORDER BY id DESC LIMIT 10', ['clam:upload']);
            $n = (int) ($store->rows('SELECT COUNT(*) AS n FROM events WHERE endpoint = ? AND created_at > ?', ['clam:upload', time() - 30 * 86400])[0]['n'] ?? 0);
            printf("  %-14s %d infected uploads in 30 days\n", $user, $n);
            foreach ($rows as $r) {
                $f = json_decode((string) $r['fields'], true);
                printf("    %s  %-15s %-8s %s  %s\n", gmdate('Y-m-d H:i', (int) $r['created_at']), $r['ip'], $r['verdict'] === 'bot' ? 'refused' : 'logged', (string) ($f['signature'] ?? ''), (string) ($f['file'] ?? ''));
            }
        }

        return 0;
    }

    /** Every regular file under a folder through clamd. Read-only: it reports, it moves nothing. */
    private function scan(): int
    {
        $path = $this->args[0] ?? '';
        if ($path === '' || !file_exists($path)) {
            return $this->fail('draco scan <folder|file> [--json] [--max-mb=25]');
        }
        $max = max(1, (int) ($this->opt['max-mb'] ?? 25)) * 1048576;
        $clam = new Clam(Config::forHost('')['clam_socket'], 30.0, $max);
        if (!$clam->ping()) {
            fwrite(STDERR, 'clamd: ' . $this->clamState(Config::forHost('')['clam_socket']) . "\n");

            return 2;
        }
        $json = isset($this->opt['json']);
        $count = ['files' => 0, 'clean' => 0, Clam::INFECTED => 0, Clam::SKIPPED => 0, Clam::ERROR => 0];
        $found = [];
        $start = microtime(true);
        $walk = is_dir($path)
            ? new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($path, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::LEAVES_ONLY, \RecursiveIteratorIterator::CATCH_GET_CHILD)
            : [new \SplFileInfo($path)];
        foreach ($walk as $file) {
            if ($file->isLink() || !$file->isFile()) {
                continue;
            }
            $count['files']++;
            $res = $clam->scanFile($file->getPathname());
            $count[$res['status']] = ($count[$res['status']] ?? 0) + 1;
            if ($res['status'] === Clam::INFECTED) {
                $found[] = ['path' => $file->getPathname(), 'signature' => $res['signature']];
                if (!$json) {
                    printf("FOUND  %s  %s\n", $res['signature'], $file->getPathname());
                }
            } elseif ($res['status'] === Clam::ERROR && !$json) {
                printf("ERROR  %s  %s\n", $res['detail'], $file->getPathname());
            }
        }
        $secs = round(microtime(true) - $start, 1);
        if ($json) {
            echo json_encode(['path' => $path, 'scanned_at' => gmdate('c'), 'seconds' => $secs, 'counts' => $count, 'found' => $found], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), "\n";
        } else {
            printf("\n%d files in %ss: %d clean, %d infected, %d skipped (links are not followed; over %d MB not scanned), %d errors\n",
                $count['files'], $secs, $count['clean'], $count[Clam::INFECTED], $count[Clam::SKIPPED], intdiv($max, 1048576), $count[Clam::ERROR]);
            if ($found !== []) {
                echo 'Nothing was moved or deleted. Look at each file before you remove it: ClamAV can be wrong.', "\n";
            }
        }

        return $found === [] ? 0 : 1;
    }

    private function geoUpdate(): int
    {
        $file = (new ServerHost(Config::forHost(''), $this->base()))->setting('geo_file');
        $error = GeoUpdate::update($file);
        if ($error !== '') {
            return $this->fail("Country list not downloaded ($error). The filter does nothing until it is there.");
        }
        @chmod($file, 0644);

        return $this->out('Country list: ' . Geo::built($file) . ' (IP geolocation by DB-IP, CC BY 4.0)');
    }
}
