<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

/**
 * Code injected into the database (docs/adr/0004), without WordPress: which fragments of a post or a
 * widget look like what intrusions leave, and how to take out only those.
 *
 * The rules aim at what attackers write, not at what sites embed: a <script> that decodes or builds
 * its own code (eval, atob, unescape, long String.fromCharCode lists, «_0x…» names, long \x runs), a
 * <script> loaded from a bare IP address, and an <iframe> nobody can see. Analytics, video and form
 * embeds do none of these.
 *
 * Decoding alone is not enough: sliders and lazy loaders decode image addresses with atob (Slider
 * Revolution on sant-francesc.eu, 5-dic-2026). «decode» needs what was decoded to reach something that
 * runs it in the same <script>: eval, Function, document.write, setTimeout/setInterval, innerHTML,
 * outerHTML, insertAdjacentHTML, or the src or text of a <script> the code creates itself.
 */
final class Inject
{
    /** Rules, also the words the screen explains. */
    public const EVAL = 'eval';
    public const DECODE = 'decode';
    public const CHAR_CODES = 'char_codes';
    public const OBFUSCATED = 'obfuscated';
    public const HEX = 'hex';
    public const IP_SOURCE = 'ip_source';
    public const HIDDEN_IFRAME = 'hidden_iframe';

    /** The fingerprint prefix of a value with ClickFix marks and nothing to take out (docs/adr/0011). */
    public const MARKS = 'marks:';

    /** Values longer than this are only read up to here (a post of several MB is not normal content). */
    public const MAX = 2097152;

    private const BODY_RULES = [
        self::EVAL => '/\beval\s*\(/i',
        self::CHAR_CODES => '/String\s*\.\s*fromCharCode\s*\(\s*\d+(\s*,\s*\d+){9,}/i',
        self::OBFUSCATED => '/\b_0x[0-9a-f]{4,}\b/i',
        self::HEX => '/(\\\\x[0-9a-f]{2}){20,}/i',
    ];

    /**
     * The suspicious fragments of one value, in the order they appear.
     *
     * @return list<array{fragment: string, rule: string}>
     */
    public static function find(string $html): array
    {
        if ($html === '' || (stripos($html, '<script') === false && stripos($html, '<iframe') === false)) {
            return [];
        }
        $html = substr($html, 0, self::MAX);
        $out = [];
        if (preg_match_all('#<script\b([^>]*)>(.*?)</script\s*>#is', $html, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE) !== false) {
            foreach ($m as $s) {
                $rule = self::scriptRule((string) $s[1][0], (string) $s[2][0]);
                if ($rule !== '') {
                    $out[(int) $s[0][1]] = ['fragment' => (string) $s[0][0], 'rule' => $rule];
                }
            }
        }
        if (preg_match_all('#<iframe\b([^>]*)>(?:.*?</iframe\s*>)?#is', $html, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE) !== false) {
            foreach ($m as $f) {
                if (self::hidden((string) $f[1][0])) {
                    $out[(int) $f[0][1]] = ['fragment' => (string) $f[0][0], 'rule' => self::HIDDEN_IFRAME];
                }
            }
        }
        ksort($out);

        return array_values($out);
    }

    /**
     * Every suspicious fragment inside a value that may be an array (a widget option), depth first.
     *
     * @param mixed $value
     * @return list<array{fragment: string, rule: string}>
     */
    public static function findDeep($value, int $depth = 0): array
    {
        if (is_string($value)) {
            return self::find($value);
        }
        if (!is_array($value) || $depth > 8) {
            return [];
        }
        $out = [];
        foreach ($value as $v) {
            foreach (self::findDeep($v, $depth + 1) as $hit) {
                $out[] = $hit;
            }
        }

        return $out;
    }

    /**
     * What identifies these findings: the SHA-256 of the fragments. A scan that finds the same
     * fragments gives the same fingerprint; cleaning refuses to run if it changed since.
     *
     * @param list<array{fragment: string, rule: string}> $hits
     */
    public static function fingerprint(array $hits): string
    {
        return hash('sha256', implode("\n", array_map(static fn (array $h): string => $h['fragment'], $hits)));
    }

    /**
     * The value without the fragments found in it now; strings inside arrays are cleaned one by one,
     * so a serialised option stays valid once serialised again. Objects are left as they are.
     *
     * @param mixed $value
     * @return mixed
     */
    public static function clean($value, int $depth = 0)
    {
        if (is_string($value)) {
            foreach (self::find($value) as $hit) {
                $value = str_replace($hit['fragment'], '', $value);
            }

            return $value;
        }
        if (!is_array($value) || $depth > 8) {
            return $value;
        }
        foreach ($value as $k => $v) {
            $value[$k] = self::clean($v, $depth + 1);
        }

        return $value;
    }

    /** @return list<string> the distinct rules behind some findings */
    public static function rules(array $hits): array
    {
        return array_values(array_unique(array_map(static fn (array $h): string => (string) $h['rule'], $hits)));
    }

    private static function scriptRule(string $attrs, string $body): string
    {
        if (preg_match('#\bsrc\s*=\s*["\']?\s*(?:https?:)?//\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?[/"\'\s>]#i', $attrs . ' ') === 1) {
            return self::IP_SOURCE;
        }
        foreach (self::BODY_RULES as $rule => $re) {
            if (preg_match($re, $body) === 1) {
                return $rule;
            }
            if ($rule === self::EVAL && self::decodedRuns($body)) {
                return self::DECODE;
            }
        }

        return '';
    }

    /** A decode call, optionally inside decodeURIComponent: the start of what a sink receives. */
    private const DECODE_CALL = '(?:decodeURIComponent\s*\(\s*)?(?:atob|unescape)\s*\(';

    /**
     * Whether something decoded with atob or unescape reaches code that runs it: straight into a sink,
     * or through a variable it was stored in.
     */
    private static function decodedRuns(string $body): bool
    {
        if (preg_match('/\b(?:atob|unescape)\s*\(/i', $body) !== 1) {
            return false;
        }
        $args = [self::DECODE_CALL];
        if (preg_match_all('/(?<![\w$.])([A-Za-z_$][\w$]*)\s*=(?!=)\s*' . self::DECODE_CALL . '/i', $body, $m) > 0) {
            foreach (array_unique($m[1]) as $var) {
                $args[] = preg_quote($var, '/') . '(?![\w$])';
            }
        }
        $sinks = [
            '\beval\s*\(',
            '\bFunction\s*\((?:[^()]*,)?',
            'document\s*\.\s*write(?:ln)?\s*\(',
            '\bset(?:Timeout|Interval)\s*\(',
            'insertAdjacentHTML\s*\(\s*[^,()]{1,40},',
            '\.(?:inner|outer)HTML\s*=(?!=)',
        ];
        if (preg_match('/createElement\s*\(\s*["\'`]script["\'`]\s*\)/i', $body) === 1) {
            $sinks[] = '\.(?:src|text|textContent|innerText)\s*=(?!=)';
            $sinks[] = 'setAttribute\s*\(\s*["\']src["\']\s*,';
        }

        return preg_match('/(?:' . implode('|', $sinks) . ')\s*(?:' . implode('|', $args) . ')/i', $body) === 1;
    }

    /** An iframe of zero or one pixel, or hidden by its style. */
    private static function hidden(string $attrs): bool
    {
        if (preg_match('/\b(width|height)\s*=\s*["\']?\s*[01](px)?\s*(["\'\s\/]|$)/i', $attrs) === 1) {
            return true;
        }
        if (preg_match('/\bstyle\s*=\s*(["\'])(.*?)\1/is', $attrs, $s) !== 1) {
            return false;
        }
        $style = strtolower((string) preg_replace('/\s+/', '', $s[2]));

        return str_contains($style, 'display:none') || str_contains($style, 'visibility:hidden')
            || preg_match('/(^|;)(width|height):[01](px)?(;|$|!)/', $style) === 1;
    }
}
