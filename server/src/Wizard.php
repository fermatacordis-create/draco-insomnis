<?php

declare(strict_types=1);

namespace DracoInsomnis\Server;

use DracoInsomnis\Core\Request;

/**
 * The web set-up (docs/adr/0014), from the guard: a request for wizardsetupdraco-<suffix>.php never
 * reaches that file. Its signature is checked, then this class answers every page; root's timer
 * (WizardRoot) writes draco.ini and deletes the files, because this PHP user can do neither for sure.
 *
 * Anything that is not right answers a bare 404: no HTTPS, someone else's session, a key that does
 * not match, a ticket that expired or was closed.
 */
final class Wizard
{
    public const COOKIE = '__Host-draco_wizard';
    public const IDLE = 900;
    public const MAX = 3600;
    public const TRIES = 5;
    /** How long the page waits for root's timer before it says so. */
    public const ROOT_WAIT = 180;
    /** The settings the set-up may write, all in the site's own [site:<host>] section. */
    public const KEYS = ['waf_mode', 'pace_mode', 'headers', 'hsts', 'admin_ips', 'lang', 'notify'];

    private string $dir;
    private string $lang = 'en';

    /**
     * @param array<string, mixed> $server  $_SERVER
     * @param array<string, mixed> $post    $_POST
     * @param array<string, mixed> $cookies $_COOKIE
     */
    public function __construct(
        private ServerHost $host,
        private array $server,
        private array $post,
        private array $cookies,
        private int $now
    ) {
        $this->dir = $host->dir() . '/wizard';
    }

    /** Whether this request is the set-up's at all (cheap: only the script's name). */
    public static function concerns(array $server): bool
    {
        $base = basename((string) ($server['SCRIPT_FILENAME'] ?? ''));

        return $base === WizardFiles::KEY || $base === WizardFiles::FINGERPRINT || preg_match(WizardFiles::TICKET, $base) === 1;
    }

    /**
     * The answer, or null when the request is not the set-up's.
     *
     * @return array{status: int, headers: list<string>, body: string}|null
     */
    public function handle(): ?array
    {
        $script = (string) ($this->server['SCRIPT_FILENAME'] ?? '');
        $base = basename($script);
        if ($base === WizardFiles::KEY || $base === WizardFiles::FINGERPRINT) {
            return self::gone();
        }
        if (preg_match(WizardFiles::TICKET, $base) !== 1) {
            return null;
        }
        if (!$this->https()) {
            return self::gone();
        }
        if (!WizardFiles::canVerify()) {
            return self::plain(503, "Draco Insomnis: this server's PHP has no sodium extension, which the web set-up needs to check its signature.\nEl PHP de este servidor no tiene la extension sodium, que el configurador necesita para comprobar su firma.");
        }
        $content = WizardFiles::read($script);
        if ($content === null) {
            return self::gone();
        }
        if (!WizardFiles::ticketValid($content)) {
            // Not ours, or changed: never runs, and goes away.
            @unlink($script);

            return self::gone();
        }
        $real = (string) (realpath($script) ?: $script);
        if (!is_dir($this->dir) && !@mkdir($this->dir, 0700, true) && !is_dir($this->dir)) {
            return self::plain(503, 'Draco Insomnis: no state folder.');
        }
        $id = substr(hash('sha256', $real), 0, 24);
        $lock = @fopen($this->dir . '/' . $id . '.lock', 'c');
        if ($lock === false || !flock($lock, LOCK_EX)) {
            return self::plain(503, 'Draco Insomnis: busy, try again.');
        }
        try {
            return $this->locked($id, $real);
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    /** @return array{status: int, headers: list<string>, body: string} */
    private function locked(string $id, string $script): array
    {
        $s = $this->load($id);
        $site = $this->siteHost();
        if ($s === null) {
            // A ticket left on the server for more than an hour before anyone opened it is too old
            // (ctime: when it was uploaded; an FTP client cannot set it back).
            if ($site === '' || $this->now - (int) @filectime($script) > self::MAX) {
                @unlink($script);

                return self::gone();
            }
            $s = [
                'v' => 1, 'id' => $id, 'script' => $script, 'dir' => dirname($script), 'host' => $site,
                'created' => $this->now, 'last' => $this->now, 'fails' => 0, 'owner' => '', 'ip' => '',
                'csrf' => '', 'step' => 'start', 'lang' => Texts::visitor(), 'closed' => false,
            ];
            $this->save($s);
        }
        $this->lang = (string) $s['lang'];
        if (!empty($s['closed']) || $site !== $s['host']) {
            return self::gone();
        }
        if ($this->now - (int) $s['created'] > self::MAX || $this->now - (int) $s['last'] > self::IDLE) {
            $this->destroy($s);

            return self::gone();
        }
        $printFile = $s['dir'] . '/' . WizardFiles::FINGERPRINT;
        $again = is_file($printFile) || is_link($printFile);

        if ($s['owner'] === '') {
            if ($again && !$this->keyMatches($s)) {
                return $this->failed($s);
            }
            if (($this->server['REQUEST_METHOD'] ?? 'GET') !== 'POST') {
                return $this->page('start', $s, ['again' => $again, 'nonce' => $this->startNonce($s)]);
            }
            if (!$this->sameOrigin() || !hash_equals($this->startNonce($s), (string) ($this->post['draco_start'] ?? ''))) {
                return self::gone();
            }
            // The first one to press «Start» keeps the set-up; any other browser gets a 404.
            $cookie = bin2hex(random_bytes(32));
            $s['owner'] = hash('sha256', $cookie);
            $s['ip'] = $this->ip();
            $s['mode'] = $again ? 'again' : 'first';
            $s['step'] = 'settings';
            $s['last'] = $this->now;
            $this->log($s, 'claimed (' . $s['mode'] . ')');

            return $this->page('settings', $s, ['values' => $this->current($s)], [self::cookie($cookie)]);
        }

        if (!hash_equals((string) $s['owner'], hash('sha256', (string) ($this->cookies[self::COOKIE] ?? ''))) || $s['ip'] !== $this->ip()) {
            return self::gone();
        }
        if ($s['mode'] === 'again' && !$this->keyMatches($s)) {
            // The key went away or changed while the set-up was open.
            return $this->failed($s);
        }
        $s['last'] = $this->now;
        if (($this->server['REQUEST_METHOD'] ?? 'GET') === 'POST') {
            if (!$this->sameOrigin() || $s['csrf'] === '' || !hash_equals((string) $s['csrf'], (string) ($this->post['draco_csrf'] ?? ''))) {
                return self::gone();
            }
            $action = (string) ($this->post['draco_action'] ?? '');
            if ($action === 'settings' && in_array($s['step'], ['settings', 'codes'], true)) {
                return $this->takeSettings($s);
            }
            if ($action === 'back' && $s['step'] === 'codes') {
                $s['step'] = 'settings';

                return $this->page('settings', $s, ['values' => $s['form'] ?? $this->current($s)]);
            }
            if ($action === 'codes' && $s['step'] === 'codes') {
                return $this->takeCodes($s);
            }

            return self::gone();
        }

        return match ($s['step']) {
            'codes' => $this->page('codes', $s, ['emails' => $s['emails']]),
            'applying' => $this->applying($s),
            default => $this->page('settings', $s, ['values' => $s['form'] ?? $this->current($s)]),
        };
    }

    /** @param array<string, mixed> $s @return array{status: int, headers: list<string>, body: string} */
    private function takeSettings(array $s): array
    {
        $form = [
            'waf_mode' => ServerHost::mode((string) ($this->post['waf_mode'] ?? 'log')),
            'pace_mode' => ServerHost::mode((string) ($this->post['pace_mode'] ?? 'log')),
            'headers' => ($this->post['headers'] ?? '') === '1' ? '1' : '0',
            'hsts' => ($this->post['hsts'] ?? '') === '1' ? '1' : '0',
            'admin_ips' => trim((string) ($this->post['admin_ips'] ?? '')),
            'lang' => ($this->post['lang'] ?? '') === 'es' ? 'es' : 'en',
            'emails' => [],
        ];
        $errors = [];
        foreach ([1, 2, 3] as $i) {
            $e = strtolower(trim((string) ($this->post['email' . $i] ?? '')));
            $form['emails'][] = $e;
            if (filter_var($e, FILTER_VALIDATE_EMAIL) === false || strlen($e) > 200) {
                $errors[] = $this->t('err_email');
            }
        }
        if ($errors === [] && count(array_unique($form['emails'])) !== 3) {
            $errors[] = $this->t('err_distinct');
        }
        $ips = Config::list($form['admin_ips']);
        if (count($ips) > 50 || array_filter($ips, static fn (string $ip): bool => !self::ipOrRange($ip)) !== []) {
            $errors[] = $this->t('err_ips');
        }
        $form['admin_ips'] = implode(', ', $ips);
        $s['form'] = $form;
        if ($errors !== []) {
            $this->save($s);

            return $this->page('settings', $s, ['values' => $form, 'errors' => array_values(array_unique($errors))]);
        }
        // From here on, the language the owner chose: the pages and the e-mails.
        $s['lang'] = $form['lang'];
        $this->lang = $form['lang'];
        if ($s['mode'] === 'first' && empty($s['key'])) {
            $s['key'] = WizardFiles::newKey();
        }
        $key = $s['mode'] === 'first' ? (string) $s['key'] : WizardFiles::keyIn((string) WizardFiles::read($s['dir'] . '/' . WizardFiles::KEY));
        $zip = WizardFiles::zip(WizardFiles::KEY, WizardFiles::keyFile((string) $s['host'], $key), $this->now);
        $s['codes'] = [];
        $s['emails'] = $form['emails'];
        $settings = $this->host->settingsArray();
        $sent = true;
        foreach ($form['emails'] as $i => $to) {
            $code = str_pad((string) random_int(0, 999999), 6, '0', STR_PAD_LEFT);
            $s['codes'][$i] = $this->codeHash($code);
            $subject = sprintf($this->t('mail_subject'), $s['host']);
            $body = sprintf($this->t('mail_body'), $code, $s['host'], $s['host']);
            $file = [['name' => 'draco-llave.zip', 'type' => 'application/zip', 'data' => $zip]];
            $ok = Mailer::configured($settings) ? Mailer::queue($this->host->dir(), $to, $subject, $body, $file) : Mailer::direct($to, $subject, $body, $file);
            $sent = $sent && $ok;
        }
        if (Mailer::configured($settings)) {
            $this->request($s, ['kind' => 'mail']);
        }
        if (!$sent) {
            $s['step'] = 'settings';
            $this->save($s);

            return $this->page('settings', $s, ['values' => $form, 'errors' => [$this->t('err_mail')]]);
        }
        $s['step'] = 'codes';
        $this->log($s, 'codes sent to 3 addresses');

        return $this->page('codes', $s, ['emails' => $form['emails']]);
    }

    /** @param array<string, mixed> $s @return array{status: int, headers: list<string>, body: string} */
    private function takeCodes(array $s): array
    {
        $good = 0;
        foreach ([0, 1, 2] as $i) {
            $typed = preg_replace('/\D/', '', (string) ($this->post['code' . ($i + 1)] ?? '')) ?? '';
            if ($typed !== '' && hash_equals((string) ($s['codes'][$i] ?? ''), $this->codeHash($typed))) {
                $good++;
            }
        }
        if ($good !== 3) {
            $s['fails'] = (int) $s['fails'] + 1;
            $this->log($s, 'wrong codes (' . $s['fails'] . ')');
            if ($s['fails'] >= self::TRIES) {
                $this->destroy($s);

                return self::gone();
            }
            $this->save($s);

            return $this->page('codes', $s, ['emails' => $s['emails'], 'errors' => [$this->t('err_codes')]]);
        }
        // Each code once: a page sent again cannot reuse them.
        $s['codes'] = [];
        $form = $s['form'];
        $key = $s['mode'] === 'first' ? (string) $s['key'] : WizardFiles::keyIn((string) WizardFiles::read($s['dir'] . '/' . WizardFiles::KEY));
        $this->request($s, [
            'kind' => 'apply',
            'settings' => [
                'waf_mode' => $form['waf_mode'], 'pace_mode' => $form['pace_mode'], 'headers' => $form['headers'], 'hsts' => $form['hsts'],
                'admin_ips' => $form['admin_ips'], 'lang' => $form['lang'], 'notify' => implode(', ', $form['emails']),
            ],
            'hash' => WizardFiles::hash($key, $this->host->secret()),
        ]);
        @unlink($this->dir . '/' . $s['id'] . '.status.json');
        $s['step'] = 'applying';
        $s['applying'] = $this->now;
        $this->log($s, 'codes confirmed, settings sent to root');

        return $this->applying($s);
    }

    /** @param array<string, mixed> $s @return array{status: int, headers: list<string>, body: string} */
    private function applying(array $s): array
    {
        $status = json_decode((string) @file_get_contents($this->dir . '/' . $s['id'] . '.status.json'), true);
        if (is_array($status) && ($status['ok'] ?? false) === true) {
            $page = $this->page('done', $s, ['test' => (string) ($status['test'] ?? '')]);
            $this->destroy($s);

            return $page;
        }
        if (is_array($status)) {
            $s['step'] = 'settings';
            @unlink($this->dir . '/' . $s['id'] . '.status.json');

            return $this->page('settings', $s, ['values' => $s['form'], 'errors' => [$this->t('err_root') . ' ' . (string) ($status['message'] ?? '')]]);
        }
        $this->save($s);

        return $this->page('applying', $s, ['late' => $this->now - (int) ($s['applying'] ?? $this->now) > self::ROOT_WAIT]);
    }

    /** A wrong or missing key: counts; at the fifth the ticket goes. @param array<string, mixed> $s */
    private function failed(array $s): array
    {
        $s['fails'] = (int) $s['fails'] + 1;
        $this->log($s, 'wrong or missing key (' . $s['fails'] . ')');
        if ($s['fails'] >= self::TRIES) {
            $this->destroy($s);
        } else {
            $this->save($s);
        }

        return self::gone();
    }

    /** @param array<string, mixed> $s */
    private function keyMatches(array $s): bool
    {
        $key = WizardFiles::keyIn((string) WizardFiles::read($s['dir'] . '/' . WizardFiles::KEY));
        $hash = WizardFiles::hashIn((string) WizardFiles::read($s['dir'] . '/' . WizardFiles::FINGERPRINT));

        return WizardFiles::matches($key, $hash, $this->host->secret());
    }

    /**
     * Closed for good: the ticket and the key out of the folder now when this PHP user may, and
     * root's timer makes sure of it (it also clears the state).
     *
     * @param array<string, mixed> $s
     */
    private function destroy(array $s): void
    {
        $s['closed'] = true;
        unset($s['key'], $s['codes']);
        @unlink((string) $s['script']);
        $key = $s['dir'] . '/' . WizardFiles::KEY;
        if (WizardFiles::keyIn((string) WizardFiles::read($key)) !== '') {
            @unlink($key);
        }
        $this->log($s, 'closed');
        $this->save($s);
        $this->request($s, ['kind' => 'sweep']);
    }

    /**
     * A request for root, signed with this folder's secret (only this PHP user and root can read it).
     *
     * @param array<string, mixed> $s
     * @param array<string, mixed> $what
     */
    private function request(array $s, array $what): void
    {
        $req = ['v' => 1, 'id' => $s['id'], 'host' => $s['host'], 'script' => $s['script'], 'at' => $this->now] + $what;
        $req['mac'] = self::mac($req, $this->host->secret());
        $file = $this->dir . '/req-' . $s['id'] . '-' . $what['kind'] . '.json';
        $tmp = $this->dir . '/.' . basename($file) . '.' . bin2hex(random_bytes(4));
        if (@file_put_contents($tmp, (string) json_encode($req, JSON_UNESCAPED_SLASHES)) !== false) {
            @chmod($tmp, 0600);
            @rename($tmp, $file);
        }
    }

    /** @param array<string, mixed> $req */
    public static function mac(array $req, string $secret): string
    {
        unset($req['mac']);
        ksort($req);

        return hash_hmac('sha256', (string) json_encode($req, JSON_UNESCAPED_SLASHES), $secret);
    }

    /** @return array<string, mixed>|null */
    private function load(string $id): ?array
    {
        $s = json_decode((string) @file_get_contents($this->dir . '/' . $id . '.json'), true);

        return is_array($s) && ($s['v'] ?? 0) === 1 ? $s : null;
    }

    /** @param array<string, mixed> $s */
    private function save(array $s): void
    {
        $file = $this->dir . '/' . $s['id'] . '.json';
        $tmp = $file . '.' . bin2hex(random_bytes(4));
        if (@file_put_contents($tmp, (string) json_encode($s, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE)) !== false) {
            @chmod($tmp, 0600);
            @rename($tmp, $file);
        }
    }

    /** @param array<string, mixed> $s */
    private function log(array $s, string $what): void
    {
        @file_put_contents($this->dir . '/wizard.log', gmdate('Y-m-d H:i:s', $this->now) . ' UTC ' . $s['host'] . ' ' . $s['id'] . ' ' . $this->ip() . ' ' . $what . "\n", FILE_APPEND | LOCK_EX);
    }

    /** The form's starting values: the site's settings now (the first time, Draco's «log» defaults). @param array<string, mixed> $s */
    private function current(array $s): array
    {
        $c = $this->host->settingsArray();
        $first = ($s['mode'] ?? 'first') === 'first';
        $emails = array_slice(array_values(array_filter(Config::list((string) ($c['notify'] ?? '')), static fn (string $e): bool => filter_var($e, FILTER_VALIDATE_EMAIL) !== false)), 0, 3);
        $ips = Config::list((string) ($c['admin_ips'] ?? ''));
        if (!in_array($this->ip(), $ips, true)) {
            $ips[] = $this->ip();
        }

        return [
            // «Log» unless the site already chose: nothing is blocked before its owner decides.
            'waf_mode' => $first ? 'log' : ServerHost::mode((string) ($c['waf_mode'] ?? 'log')),
            'pace_mode' => $first ? 'log' : ServerHost::mode((string) ($c['pace_mode'] ?? 'off')),
            'headers' => in_array(strtolower((string) ($c['headers'] ?? '')), ['1', 'yes', 'on', 'true'], true) ? '1' : '0',
            'hsts' => in_array(strtolower((string) ($c['hsts'] ?? '')), ['1', 'yes', 'on', 'true'], true) ? '1' : '0',
            'admin_ips' => implode(', ', $ips),
            'lang' => ($c['lang'] ?? '') === 'es' || ($first && $this->lang === 'es') ? 'es' : 'en',
            'emails' => array_pad($emails, 3, ''),
        ];
    }

    /**
     * HTTPS from the browser: PHP's own flag, or X-Forwarded-Proto from a proxy declared in draco.ini
     * (proxy_header and trusted_proxies), the same trust Draco gives to the visitor's address. From
     * anywhere else that header is ignored: anyone can send it over plain HTTP.
     */
    public function https(): bool
    {
        $on = strtolower((string) ($this->server['HTTPS'] ?? ''));
        if ($on !== '' && $on !== 'off') {
            return true;
        }
        $mode = $this->host->setting('proxy_header');
        if ($mode === '' || strtolower(trim((string) ($this->server['HTTP_X_FORWARDED_PROTO'] ?? ''))) !== 'https') {
            return false;
        }

        return $this->req()->fromTrustedProxy($mode, $this->host->setting('trusted_proxies'));
    }

    private function req(): Request
    {
        return new Request(
            (string) ($this->server['REQUEST_METHOD'] ?? 'GET'),
            '/',
            '',
            [],
            [],
            '',
            '',
            (string) ($this->server['REMOTE_ADDR'] ?? ''),
            (string) ($this->server['HTTP_CF_CONNECTING_IP'] ?? ''),
            (string) ($this->server['HTTP_X_FORWARDED_FOR'] ?? ''),
            ''
        );
    }

    private function ip(): string
    {
        return $this->req()->via($this->host);
    }

    /** The site's host name, lower case, without port; '' when it is not a sane one. */
    private function siteHost(): string
    {
        $h = strtolower(preg_replace('/:\d+$/', '', trim((string) ($this->server['HTTP_HOST'] ?? ''))) ?? '');

        return preg_match('/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/', $h) === 1 && strlen($h) <= 253 ? $h : '';
    }

    /** A browser's POST from another site carries its Origin: refused. */
    private function sameOrigin(): bool
    {
        $origin = (string) ($this->server['HTTP_ORIGIN'] ?? '');
        if ($origin === '') {
            return true;
        }

        return strtolower((string) parse_url($origin, PHP_URL_HOST)) === $this->siteHost();
    }

    /** @param array<string, mixed> $s */
    private function startNonce(array $s): string
    {
        return hash_hmac('sha256', 'start|' . $s['id'] . '|' . $s['created'], $this->host->secret());
    }

    private function codeHash(string $code): string
    {
        return hash_hmac('sha256', 'code|' . $code, $this->host->secret());
    }

    public static function ipOrRange(string $v): bool
    {
        if (filter_var($v, FILTER_VALIDATE_IP) !== false) {
            return true;
        }
        if (!preg_match('#^([^/]+)/(\d{1,3})$#', $v, $m) || filter_var($m[1], FILTER_VALIDATE_IP) === false) {
            return false;
        }

        return (int) $m[2] <= (str_contains($m[1], ':') ? 128 : 32);
    }

    private static function cookie(string $value): string
    {
        return 'Set-Cookie: ' . self::COOKIE . '=' . $value . '; Path=/; Secure; HttpOnly; SameSite=Strict';
    }

    /** @return array{status: int, headers: list<string>, body: string} */
    public static function gone(): array
    {
        return ['status' => 404, 'headers' => ['Content-Type: text/plain; charset=UTF-8', 'Cache-Control: no-store', 'X-Robots-Tag: noindex, nofollow'], 'body' => ''];
    }

    /** @return array{status: int, headers: list<string>, body: string} */
    private static function plain(int $status, string $text): array
    {
        return ['status' => $status, 'headers' => ['Content-Type: text/plain; charset=UTF-8', 'Cache-Control: no-store', 'X-Robots-Tag: noindex, nofollow'], 'body' => $text . "\n"];
    }

    private function t(string $id): string
    {
        return WizardTexts::get($this->lang, $id);
    }

    /**
     * One page. A new CSRF token on every page, so an old form sent again is refused.
     *
     * @param array<string, mixed> $s
     * @param array<string, mixed> $data
     * @param list<string> $extra
     * @return array{status: int, headers: list<string>, body: string}
     */
    private function page(string $which, array &$s, array $data, array $extra = []): array
    {
        if (empty($s['closed'])) {
            $s['csrf'] = $s['owner'] !== '' ? bin2hex(random_bytes(16)) : '';
            $this->save($s);
        }
        $body = WizardPage::render($which, $this->lang, (string) $s['host'], (string) $s['csrf'], $data);
        $headers = [
            'Content-Type: text/html; charset=UTF-8',
            'Cache-Control: no-store',
            'X-Robots-Tag: noindex, nofollow',
            // The address holds the ticket's secret name: it must never leave for another site in a Referer.
            // Not no-referrer: with it, browsers send «Origin: null» on the page's own forms, which sameOrigin()
            // refuses, so «Start» answered 404 in every browser. The page loads nothing, so only its own forms see it.
            'Referrer-Policy: same-origin',
            'X-Content-Type-Options: nosniff',
            "Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
            'X-Frame-Options: DENY',
        ];

        return ['status' => 200, 'headers' => array_merge($headers, $extra), 'body' => $body];
    }
}
