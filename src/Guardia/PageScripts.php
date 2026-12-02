<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

/**
 * What the home page sends a visitor (docs/adr/0011), without WordPress: where its code comes from, and
 * the marks of ClickFix.
 *
 * ClickFix is a fake «verify you are human» box injected into a hacked site: it copies a command to the
 * visitor's clipboard and asks them to paste it in Windows' Run box (Win+R) or a terminal. The command
 * installs malware on the visitor's computer, not on the server. Three marks are looked for, each on its
 * own strong enough to be worth a look and rare on ordinary sites:
 *
 * - clipboard_command: code that writes to the clipboard AND carries a command line (PowerShell, mshta,
 *   cmd /c, curl … | sh …);
 * - run_box: text that tells the visitor to press Win+R (or open a terminal) AND to paste, next to a
 *   «verify you are human» wording;
 * - blockchain_loader: code that asks a public blockchain node for its next stage (eth_call to a BNB
 *   Chain or similar address), the trick known as EtherHiding.
 */
final class PageScripts
{
    public const CLIPBOARD = 'clipboard_command';
    public const RUN_BOX = 'run_box';
    public const BLOCKCHAIN = 'blockchain_loader';

    /** External scripts looked at, at most, and bytes read of each page or script. */
    public const MAX_SCRIPTS = 10;
    public const MAX_BYTES = 1048576;

    private const COPY = '/navigator\s*\.\s*clipboard\s*\.\s*write(Text)?\s*\(|execCommand\s*\(\s*["\']copy["\']|clipboardData\s*\.\s*setData\s*\(/i';
    private const COMMAND = '/\b(powershell(\.exe)?|pwsh|mshta(\.exe)?|cmd(\.exe)?\s+\/[ck]\b|invoke-(expression|webrequest|restmethod)|\biex\s*[\(\$]|start-process|bitsadmin|certutil(\.exe)?\s+-urlcache|rundll32|regsvr32|msiexec(\.exe)?\s+\/[iq]|conhost(\.exe)?\s+--headless|osascript\s+-e|curl\s+-[a-z]*s[a-z]*\s+[^\n|]{1,200}\|\s*(ba|z)?sh\b)/i';
    private const RUN = '/(\b(win(dows)?|tecla\s+(de\s+)?windows)\s*(key\s*)?(\+|\s+y\s+|\s+and\s+)\s*["\']?r\b|⊞\s*\+?\s*r\b|\b(cmd|command|⌘)\s*\+\s*(space|espacio)\b|\bopen\s+(the\s+)?terminal\b|\babre\s+(el\s+)?terminal\b)/iu';
    private const PASTE = '/(\b(ctrl|control|cmd|command)\s*\+\s*["\']?v\b|⌘\s*\+?\s*v\b|\bpaste\b|\bpega\b|\bpegar\b)/iu';
    private const VERIFY = '/(verif(y|ication|ica|icación|icar)|captcha|not\s+a\s+robot|no\s+soy\s+un\s+robot|are\s+you\s+(a\s+)?human|eres\s+humano|human\s+verification|cloudflare|ray\s+id)/iu';
    private const CHAIN = '/(bsc-dataseed|data-seed-prebsc|bsc-testnet|bsc-rpc|binance\.org|opbnb|polygon-rpc|rpc\.ankr\.com\/bsc|bsc\.publicnode)/i';

    /**
     * The scripts a page loads from other sites.
     *
     * @param list<string> $own the site's own host names (lower case)
     * @return list<array{url: string, host: string}> in page order, each address once
     */
    public static function external(string $html, array $own): array
    {
        $out = [];
        if (preg_match_all('#<script\b[^>]*\bsrc\s*=\s*(["\']?)([^"\'\s>]+)\1#i', substr($html, 0, self::MAX_BYTES), $m) === false) {
            return [];
        }
        foreach ($m[2] as $src) {
            $src = html_entity_decode((string) $src, ENT_QUOTES);
            if (str_starts_with($src, '//')) {
                $src = 'https:' . $src;
            }
            if (preg_match('#^https?://#i', $src) !== 1) {
                continue; // relative: the site's own file, watched on disk
            }
            $host = strtolower((string) parse_url($src, PHP_URL_HOST)); // phpcs:ignore WordPress.WP.AlternativeFunctions.parse_url_parse_url -- this class runs without WordPress (unit tests); PHP 8 parse_url is consistent
            if ($host === '' || self::isOwn($host, $own) || isset($out[$src])) {
                continue;
            }
            $out[$src] = ['url' => $src, 'host' => $host];
        }

        return array_values($out);
    }

    /**
     * The other sites a page loads from, by what it loads (docs/adr/0012): scripts, frames and style sheets.
     *
     * @param list<string> $own the site's own host names (lower case)
     * @return array<string, list<string>> host => ['script', 'frame', 'style'], hosts sorted
     */
    public static function thirdParties(string $html, array $own): array
    {
        $html = substr($html, 0, self::MAX_BYTES);
        $patterns = [
            'script' => '#<script\b[^>]*\bsrc\s*=\s*(["\']?)([^"\'\s>]+)\1#i',
            'frame' => '#<iframe\b[^>]*\bsrc\s*=\s*(["\']?)([^"\'\s>]+)\1#i',
            'style' => '#<link\b(?=[^>]*\brel\s*=\s*["\']?stylesheet)[^>]*\bhref\s*=\s*(["\']?)([^"\'\s>]+)\1#i',
        ];
        $out = [];
        foreach ($patterns as $kind => $re) {
            if (preg_match_all($re, $html, $m) === false) {
                continue;
            }
            foreach ($m[2] as $url) {
                $host = self::hostOf(html_entity_decode((string) $url, ENT_QUOTES));
                if ($host === '' || self::isOwn($host, $own)) {
                    continue;
                }
                $out[$host][$kind] = true;
            }
        }
        ksort($out);

        return array_map(static fn (array $k): array => array_keys($k), $out);
    }

    /** The host of an absolute or protocol-relative http(s) address, lower case; '' otherwise. */
    public static function hostOf(string $url): string
    {
        if (str_starts_with($url, '//')) {
            $url = 'https:' . $url;
        }
        if (preg_match('#^https?://#i', $url) !== 1) {
            return '';
        }
        $host = strtolower((string) parse_url($url, PHP_URL_HOST)); // phpcs:ignore WordPress.WP.AlternativeFunctions.parse_url_parse_url -- this class runs without WordPress (unit tests)

        return preg_match('/^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?)+$/', $host) === 1 ? $host : '';
    }

    /** The external hosts of a page, sorted, each once. @param list<string> $own @return list<string> */
    public static function hosts(string $html, array $own): array
    {
        $hosts = array_values(array_unique(array_column(self::external($html, $own), 'host')));
        sort($hosts);

        return $hosts;
    }

    /** The text of the page's inline scripts, joined. */
    public static function inline(string $html): string
    {
        if (preg_match_all('#<script\b(?![^>]*\bsrc\s*=)[^>]*>(.*?)</script\s*>#is', substr($html, 0, self::MAX_BYTES), $m) === false) {
            return '';
        }

        return implode("\n", array_map('strval', $m[1]));
    }

    /**
     * The ClickFix marks in some code or page text.
     *
     * @return list<string> CLIPBOARD, RUN_BOX, BLOCKCHAIN
     */
    public static function clickfix(string $text): array
    {
        $text = substr($text, 0, self::MAX_BYTES);
        $out = [];
        if (preg_match(self::COPY, $text) === 1 && preg_match(self::COMMAND, $text) === 1) {
            $out[] = self::CLIPBOARD;
        }
        $plain = self::plain($text);
        if (preg_match(self::RUN, $plain) === 1 && preg_match(self::PASTE, $plain) === 1 && preg_match(self::VERIFY, $plain) === 1) {
            $out[] = self::RUN_BOX;
        }
        if (stripos($text, 'eth_call') !== false && preg_match(self::CHAIN, $text) === 1) {
            $out[] = self::BLOCKCHAIN;
        }

        return $out;
    }

    /** A host is the site's own when it is one of $own or the same with or without «www.». @param list<string> $own */
    public static function isOwn(string $host, array $own): bool
    {
        $bare = static fn (string $h): string => (string) preg_replace('/^www\./', '', strtolower($h));
        foreach ($own as $o) {
            if ($bare($o) !== '' && $bare($o) === $bare($host)) {
                return true;
            }
        }

        return false;
    }

    /** Text without tags and entities, with spaces collapsed, so «Win</b> + <b>R» still reads «Win + R». */
    private static function plain(string $text): string
    {
        $t = html_entity_decode((string) preg_replace('/<[^>]*>/', ' ', $text), ENT_QUOTES | ENT_HTML5, 'UTF-8');

        return (string) preg_replace('/\s+/u', ' ', $t);
    }
}
