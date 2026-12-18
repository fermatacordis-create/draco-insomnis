<?php

declare(strict_types=1);

namespace DracoInsomnis\Core;

/**
 * Draco Insomnis early protection: runs before WordPress, called by the small file PHP's auto_prepend_file
 * points at (written by Draco > Firewall > Early protection). The firewall rules and the block list,
 * nothing that needs the database. What it refuses is written to a file that WordPress imports into the
 * firewall's list on its next request.
 *
 * Any error of its own is written to the PHP log and the request goes on: a broken guard must never take
 * the site down. Plain PHP: WordPress is not loaded yet, so its functions (wp_parse_url(),
 * wp_strip_all_tags(), esc_html()) do not exist here.
 */
final class EarlyRun
{
    /** Only through the stub, which names the configuration file; never on the command line, never twice. */
    public static function run(string $configFile): void
    {
        if (PHP_SAPI === 'cli' || defined('DRACO_INSOMNIS_EARLY_RAN')) {
            return;
        }
        define('DRACO_INSOMNIS_EARLY_RAN', true);
        try {
            if (!is_file($configFile)) {
                return;
            }
            $config = include $configFile;
            if (!is_array($config)) {
                return;
            }
            foreach (['NetList', 'WafRules', 'Host', 'Request', 'BotLists', 'EarlyGuard', 'Firewall'] as $class) {
                if (!class_exists(__NAMESPACE__ . '\\' . $class, false) && !interface_exists(__NAMESPACE__ . '\\' . $class, false)) {
                    require_once __DIR__ . '/' . $class . '.php';
                }
            }
            // phpcs:disable WordPress.Security, WordPress.WP.AlternativeFunctions -- WordPress is not loaded yet; the request is only inspected here.
            $s = static fn (string $k): string => isset($_SERVER[$k]) && is_string($_SERVER[$k]) ? $_SERVER[$k] : '';
            $probe = isset($_GET[EarlyGuard::PROBE_PARAM]) && is_string($_GET[EarlyGuard::PROBE_PARAM]) ? $_GET[EarlyGuard::PROBE_PARAM] : '';
            if ($probe !== '' && EarlyGuard::isProbe($config, $probe)) {
                header(EarlyGuard::PROBE_HEADER . ': on');
                header('Cache-Control: no-store');
                http_response_code(204);
                exit;
            }
            $method = strtoupper($s('REQUEST_METHOD')) ?: 'GET';
            $uri = $s('REQUEST_URI');
            $params = array_merge($_GET, $method === 'POST' ? $_POST : []);
            $request = new Request(
                $method,
                rawurldecode((string) parse_url($uri, PHP_URL_PATH)),
                urldecode((string) parse_url($uri, PHP_URL_QUERY)),
                WafRules::flatten($params),
                [],
                strip_tags($s('HTTP_USER_AGENT')),
                $s('HTTP_USER_AGENT'),
                $s('REMOTE_ADDR'),
                $s('HTTP_CF_CONNECTING_IP'),
                $s('HTTP_X_FORWARDED_FOR'),
                '',
            );
            $decision = EarlyGuard::decide($config, $request, array_map('strval', array_keys($_COOKIE)), time());
            // phpcs:enable
            if ($decision['action'] === 'pass') {
                return;
            }
            $log = dirname($configFile) . '/early-events.log';
            if ($decision['rule'] === 'fake_bot') {
                // A day counter for all of them, and a line in the log only for a sample (BotLists::countFake).
                $seen = BotLists::countFake(dirname($configFile), time());
                if ($seen['sample'] && (!is_file($log) || filesize($log) < 2 * 1024 * 1024)) {
                    file_put_contents($log, EarlyGuard::logLine($request, $decision['ip'], 'fake_bot', $decision['action'], time()), FILE_APPEND | LOCK_EX); // phpcs:ignore WordPress.WP.AlternativeFunctions -- WordPress is not loaded yet
                }
                if ($decision['action'] === 'block') {
                    BotLists::refuse();
                    exit;
                }

                return;
            }
            if (!is_file($log) || filesize($log) < 2 * 1024 * 1024) {
                file_put_contents($log, EarlyGuard::logLine($request, $decision['ip'], $decision['rule'], $decision['action'], time()), FILE_APPEND | LOCK_EX); // phpcs:ignore WordPress.WP.AlternativeFunctions -- WordPress is not loaded yet
            }
            if ($decision['action'] !== 'block') {
                return;
            }
            http_response_code(403);
            header('Content-Type: text/html; charset=UTF-8');
            header('Cache-Control: no-store');
            header('X-Robots-Tag: noindex, nofollow');
            $texts = (array) ($config['texts'] ?? []);
            $page = Firewall::page(
                (string) ($texts['title'] ?? 'Request blocked'),
                (string) ($texts['text'] ?? 'This request was stopped for security reasons.'),
                $decision['rule']
            );
            echo $page; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- every text is escaped inside Firewall::page()
            exit;
        } catch (\Throwable $e) {
            error_log('Draco Insomnis early protection: ' . get_class($e) . ': ' . $e->getMessage()); // phpcs:ignore WordPress.PHP.DevelopmentFunctions
        }
    }
}
