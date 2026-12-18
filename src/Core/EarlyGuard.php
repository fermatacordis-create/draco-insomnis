<?php

declare(strict_types=1);

namespace DracoInsomnis\Core;

/**
 * Early protection: the firewall rules run through PHP's auto_prepend_file, before the CMS and its
 * plugins load, so an attack on a vulnerable plugin is refused before that plugin's code exists.
 *
 * This class is the part without a CMS: what to do with a request given a configuration array that the
 * CMS wrote beforehand, and the text of the files and server lines involved. It never touches the disk.
 *
 * What it does not do, on purpose: anything for a request that carries a login cookie (the CMS's own
 * firewall checks the real user a moment later, so a forged cookie only moves the request to the
 * normal check), and nothing at all once the configuration is older than its expiry (the CMS refreshes
 * it every day; a CMS that is switched off or removed stops refreshing it, and the guard goes quiet).
 */
final class EarlyGuard
{
    public const MARK = 'Draco Early';
    public const EXPIRES_AFTER = 3 * 86400;
    public const PROBE_PARAM = 'draco_early_probe';
    public const PROBE_HEADER = 'X-Draco-Early';

    /** Paths where an address on the block list is refused (it may still read the rest of the site). */
    private const SENSITIVE = ['/wp-login.php', '/xmlrpc.php'];

    /**
     * @param array<string, mixed> $config As written by configPhp(): mode, admin_ips, blocked, proxy_header,
     *                                     trusted_proxies, login_cookie, expires.
     * @param list<string>         $cookieNames
     * @return array{action: 'pass'|'log'|'block', rule: string, ip: string}
     */
    public static function decide(array $config, Request $r, array $cookieNames, int $now): array
    {
        $pass = ['action' => 'pass', 'rule' => '', 'ip' => ''];
        $botsMode = (string) ($config['bots_mode'] ?? 'off');
        $wafMode = (string) ($config['mode'] ?? '');
        $bots = in_array($botsMode, ['log', 'block'], true);
        if ((int) ($config['expires'] ?? 0) < $now || (!$bots && !in_array($wafMode, ['log', 'block'], true))) {
            return $pass;
        }
        $prefix = (string) ($config['login_cookie'] ?? 'wordpress_logged_in_');
        foreach ($cookieNames as $name) {
            if ($prefix !== '' && str_starts_with((string) $name, $prefix)) {
                return $pass;
            }
        }
        $ip = $r->ip((string) ($config['proxy_header'] ?? ''), (string) ($config['trusted_proxies'] ?? ''));
        if (in_array($ip, (array) ($config['admin_ips'] ?? []), true)) {
            return $pass;
        }
        // A crawler's name from an address its company does not use (BotLists). Works with the firewall off.
        if ($bots && BotLists::verdict($r->rawUserAgent, $ip, (array) ($config['bots'] ?? []), $now) === 'fake') {
            return ['action' => $botsMode === 'block' ? 'block' : 'log', 'rule' => 'fake_bot', 'ip' => $ip];
        }
        if (!in_array($wafMode, ['log', 'block'], true)) {
            return $pass;
        }
        $action = $wafMode === 'block' ? 'block' : 'log';
        $sensitive = $r->method === 'POST';
        foreach (self::SENSITIVE as $ending) {
            $sensitive = $sensitive || str_ends_with($r->path, $ending);
        }
        if ($sensitive && NetList::contains(array_values(array_map('strval', (array) ($config['blocked'] ?? []))), $ip)) {
            return ['action' => $action, 'rule' => 'blocked', 'ip' => $ip];
        }
        $rule = WafRules::inspect([
            'path' => $r->path,
            'query' => $r->query,
            'params' => $r->params,
            'user_agent' => $r->rawUserAgent,
        ]);

        return $rule === null ? $pass : ['action' => $action, 'rule' => $rule, 'ip' => $ip];
    }

    /** True when this request is the CMS's own check that the guard runs (constant-time). */
    public static function isProbe(array $config, string $given): bool
    {
        $want = (string) ($config['probe'] ?? '');

        return $want !== '' && $given !== '' && hash_equals($want, $given);
    }

    /** One line of the event file the CMS imports later (JSON, no newline inside). */
    public static function logLine(Request $r, string $ip, string $rule, string $action, int $now): string
    {
        return json_encode([
            't' => $now,
            'ip' => $ip,
            'remote' => $r->remote(),
            'rule' => $rule,
            'action' => $action,
            'method' => $r->method,
            'path' => substr($r->path, 0, 200),
            'query' => substr($r->query, 0, 300),
            'ua' => substr($r->userAgent, 0, 255),
        ], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE) . "\n";
    }

    /** @return array<string, string>|null A line read back, or null when it is not one of ours. */
    public static function parseLine(string $line): ?array
    {
        $d = json_decode(trim($line), true);
        if (!is_array($d) || !isset($d['t'], $d['ip'], $d['rule'], $d['action']) || !is_string($d['rule'])) {
            return null;
        }
        $out = [];
        foreach (['t', 'ip', 'remote', 'rule', 'action', 'method', 'path', 'query', 'ua'] as $k) {
            $out[$k] = is_scalar($d[$k] ?? '') ? (string) ($d[$k] ?? '') : '';
        }

        return preg_match('/^[a-z0-9_]{1,40}$/', $out['rule']) === 1 && filter_var($out['ip'], FILTER_VALIDATE_IP) !== false ? $out : null;
    }

    /** @param array<string, mixed> $config */
    public static function configPhp(array $config): string
    {
        // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_var_export -- writes a PHP file, not debug output
        return "<?php\n// Draco Insomnis, early protection: written by the site, read before it loads. Do not edit.\nreturn " . var_export($config, true) . ";\n";
    }

    /**
     * The file auto_prepend_file points at. It lives outside the plugin folder, so removing the plugin by
     * hand never leaves PHP pointing at a missing file (a missing prepend file stops every request).
     */
    public static function stub(string $guardFile, string $configFile): string
    {
        // phpcs:disable WordPress.PHP.DevelopmentFunctions.error_log_var_export -- writes a PHP file, not debug output
        return "<?php\n"
            . "// Draco Insomnis early protection. Loaded first by PHP (auto_prepend_file); does nothing when Draco is gone.\n"
            . "// Switch it off from Draco > Firewall, not by deleting this file: PHP would stop with an error.\n"
            . 'if (!defined(\'DRACO_INSOMNIS_EARLY\') && is_file(' . var_export($guardFile, true) . ")) {\n"
            . '    define(\'DRACO_INSOMNIS_EARLY\', ' . var_export($configFile, true) . ");\n"
            . '    include_once ' . var_export($guardFile, true) . ";\n"
            . '    if (class_exists(' . var_export(EarlyRun::class, true) . ", false)) {\n"
            . '        \\' . EarlyRun::class . "::run(DRACO_INSOMNIS_EARLY);\n"
            . "    }\n"
            . "}\n";
        // phpcs:enable
    }

    /** The lines for .htaccess (mod_php and LiteSpeed) or .user.ini (PHP-FPM, CGI). */
    public static function section(string $kind, string $stubFile): string
    {
        $path = str_replace('"', '', $stubFile);
        if ($kind === 'htaccess') {
            return "# BEGIN " . self::MARK . "\n"
                . "<IfModule LiteSpeed>\nphp_value auto_prepend_file \"{$path}\"\n</IfModule>\n"
                . "<IfModule mod_php.c>\nphp_value auto_prepend_file \"{$path}\"\n</IfModule>\n"
                . "<IfModule mod_php7.c>\nphp_value auto_prepend_file \"{$path}\"\n</IfModule>\n"
                . "<IfModule mod_php8.c>\nphp_value auto_prepend_file \"{$path}\"\n</IfModule>\n"
                . "# END " . self::MARK . "\n";
        }

        return "; BEGIN " . self::MARK . "\nauto_prepend_file = \"{$path}\"\n; END " . self::MARK . "\n";
    }

    /** The file without Draco's section. */
    public static function strip(string $text): string
    {
        return (string) preg_replace('/^[#;] BEGIN ' . preg_quote(self::MARK, '/') . '\R.*?^[#;] END ' . preg_quote(self::MARK, '/') . '(?:\R|$)/ms', '', $text);
    }

    public static function has(string $text): bool
    {
        return self::strip($text) !== $text;
    }

    /**
     * Draco's section first: in .htaccess an earlier php_value wins nothing, but a section at the top is
     * easy to find; in .user.ini a later auto_prepend_file line would replace it, so another one is
     * refused before writing (see otherPrepend()).
     */
    public static function apply(string $text, string $kind, string $stubFile): string
    {
        $rest = ltrim(self::strip($text), "\r\n");

        return self::section($kind, $stubFile) . ($rest !== '' ? "\n" . $rest : '');
    }

    /** Another auto_prepend_file already in the file (Wordfence and others): the site owner must choose. */
    public static function otherPrepend(string $text): bool
    {
        return preg_match('/^\s*(php_value\s+)?auto_prepend_file\b/mi', self::strip($text)) === 1;
    }

    /** Where to write, from PHP's SAPI: '' when this server cannot take it from the site's own files. */
    public static function kind(string $sapi, string $userIniName): string
    {
        if (in_array($sapi, ['apache2handler', 'litespeed'], true)) {
            return 'htaccess';
        }
        if (in_array($sapi, ['fpm-fcgi', 'cgi-fcgi', 'cgi'], true) && $userIniName !== '') {
            return 'user_ini';
        }

        return '';
    }
}
