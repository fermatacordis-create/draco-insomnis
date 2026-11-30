<?php

declare(strict_types=1);

namespace DracoInsomnis\Gate;

use DracoInsomnis\Gate\Feeds\LinkFeed;
use DracoInsomnis\Gate\Feeds\Phishtank;
use DracoInsomnis\Gate\Feeds\Tweetfeed;
use DracoInsomnis\Gate\Feeds\Urlhaus;
use DracoInsomnis\Input;
use DracoInsomnis\Shield\Guard;
use DracoInsomnis\Shield\Store;

defined('ABSPATH') || exit;

/**
 * Malicious links: links in comments and contact forms are checked against public lists, locally.
 * Nothing a visitor writes is sent anywhere: the site downloads each list twice a day and looks links
 * up in its own copy (a sorted index of short hashes, searched without loading it).
 *
 * Each list is a LinkFeed (docs/adr/0001, docs/adr/0007) that says where its terms let it run and whether
 * its entries are verified:
 * - URLhaus (abuse.ch), malware links: standalone plugin only; the owner's key and confirmation.
 * - PhishTank (Cisco Talos), verified phishing still online: everywhere; a key is optional.
 * - TweetFeed, links security researchers posted in the last 30 days: everywhere (CC0), not verified.
 *
 * A verified list stops what it finds (comment to spam, contact message not delivered). A list that is not
 * verified holds the comment for moderation and adds a warning to the contact message: nothing is lost
 * through a mistake in it. Verified lists are always looked at first.
 *
 * Keys live in wp-config.php, never in the database, on screen or in a log. Exact URLs are matched, not
 * whole domains: the lists hold many hacked legitimate sites. Hosts that are bare IP addresses match as a
 * whole, and so does a front-page entry of a list of sites made for phishing, except on shared services
 * where only the exact link counts.
 */
final class LinkCheck
{
    // The names the screen, the tests and older code use; the lists themselves are in Feeds\.
    public const OPTION_ENABLED = Urlhaus::OPTION_ENABLED;
    public const OPTION_CONFIRMED = Urlhaus::OPTION_CONFIRMED;
    public const OPTION_STATE = Urlhaus::OPTION_STATE;
    public const KEY_CONSTANT = Urlhaus::KEY_CONSTANT;
    public const DEFAULT_EXPORT = Urlhaus::DEFAULT_EXPORT;
    public const HOOK_UPDATE = 'draco_urlhaus_update';
    public const URLHAUS = Urlhaus::ID;
    public const PHISHTANK = Phishtank::ID;
    public const TWEETFEED = Tweetfeed::ID;
    public const PT_OPTION_ENABLED = Phishtank::OPTION_ENABLED;
    public const PT_OPTION_STATE = Phishtank::OPTION_STATE;
    public const PT_KEY_CONSTANT = Phishtank::KEY_CONSTANT;
    public const PT_TERMS = Phishtank::TERMS;
    public const TERMS = 'https://abuse.ch/terms-of-use/';
    public const SPAMHAUS = 'https://www.spamhaus.com/data-access/abusech-api/';
    /** A list that has not changed for this long is shown as stale. */
    public const STALE_AFTER = 7 * DAY_IN_SECONDS;
    /** Shared services: a front-page entry there never stands for the whole host. */
    private const SHARED_HOSTS = [
        'google.com', 'www.google.com', 'docs.google.com', 'drive.google.com', 'sites.google.com', 'forms.gle',
        'dropbox.com', 'www.dropbox.com', 'onedrive.live.com', '1drv.ms', 'github.com', 'gist.github.com',
        't.me', 'bit.ly', 'tinyurl.com', 'linktr.ee', 'wa.me', 'facebook.com', 'www.facebook.com',
        'instagram.com', 'www.instagram.com', 'x.com', 'twitter.com', 'youtube.com', 'www.youtube.com',
        'app.smartsheet.com', 'raw.githubusercontent.com', 'pastebin.com', 'discord.com', 'discord.gg',
    ];
    private const LINE = 17; // 16 hex characters of the hash + "\n"
    private const MAX_LINKS = 50;

    /** @var array<string, LinkFeed>|null */
    private static ?array $feeds = null;

    public static function register(): void
    {
        add_action(self::HOOK_UPDATE, [self::class, 'updateAll']);
        if (self::activeFeeds() === []) {
            return;
        }
        // Before the comment hold (99), so a malicious comment never gets a confirmation e-mail.
        add_filter('pre_comment_approved', [self::class, 'comment'], 98, 2);
        // A warning from a list that is not verified is written into the message before it is held or sent.
        add_filter('wp_mail', [self::class, 'warn'], 99);
        // Before the form hold (10): a malicious message is dropped without a trace for the sender.
        add_filter('pre_wp_mail', [self::class, 'mail'], 5, 2);
        if (!wp_next_scheduled(self::HOOK_UPDATE)) {
            wp_schedule_event(time() + 300, 'twicedaily', self::HOOK_UPDATE);
        }
    }

    /**
     * Every list, verified ones first: that is the order they are looked at.
     *
     * @return array<string, LinkFeed>
     */
    public static function feeds(): array
    {
        if (self::$feeds === null) {
            self::$feeds = [];
            foreach ([new Urlhaus(), new Phishtank(), new Tweetfeed()] as $feed) {
                self::$feeds[$feed->id()] = $feed;
            }
        }

        return self::$feeds;
    }

    public static function feed(string $id): ?LinkFeed
    {
        return self::feeds()[$id] ?? null;
    }

    public static function verified(string $id): bool
    {
        $feed = self::feed($id);

        return $feed === null || $feed->verified();
    }

    /** URLhaus is available here at all (the standalone plugin only). */
    public static function available(): bool
    {
        return (new Urlhaus())->allowedHere();
    }

    public static function hasKey(): bool
    {
        return (new Urlhaus())->hasKey();
    }

    /** URLhaus is on. */
    public static function active(): bool
    {
        return self::isOn(self::URLHAUS);
    }

    public static function phishtankActive(): bool
    {
        return self::isOn(self::PHISHTANK);
    }

    public static function phishtankHasKey(): bool
    {
        return (new Phishtank())->hasKey();
    }

    public static function isOn(string $id): bool
    {
        $feed = self::feed($id);

        return $feed !== null && $feed->active();
    }

    /** @return list<string> the lists switched on here, verified ones first */
    public static function activeFeeds(): array
    {
        $out = [];
        foreach (self::feeds() as $id => $feed) {
            if ($feed->active()) {
                $out[] = $id;
            }
        }

        return $out;
    }

    /** @return array{updated: int, count: int, error: string, changed: int} */
    public static function state(string $feed = self::URLHAUS): array
    {
        $s = get_option(self::stateOption($feed), []);
        $s = is_array($s) ? $s : [];

        return ['updated' => (int) ($s['updated'] ?? 0), 'count' => (int) ($s['count'] ?? 0), 'error' => (string) ($s['error'] ?? ''), 'changed' => (int) ($s['changed'] ?? 0)];
    }

    private static function stateOption(string $feed): string
    {
        return (self::feed($feed) ?? new Urlhaus())->stateOption();
    }

    /** Downloaded, but its content has not changed for a week: the list may no longer be kept. */
    public static function stale(string $feed, ?int $now = null): bool
    {
        $changed = self::state($feed)['changed'];

        return $changed > 0 && ($now ?? time()) - $changed > self::STALE_AFTER;
    }

    public static function indexFile(string $feed = self::URLHAUS): string
    {
        $up = wp_upload_dir(null, false);
        $id = self::feed($feed) !== null ? $feed : self::URLHAUS;

        return wp_normalize_path(trailingslashit((string) $up['basedir']) . 'draco-insomnis/' . $id . '.idx');
    }

    /** One URL as it is compared: lower-case scheme and host, no default port, no fragment. */
    public static function normalize(string $url): string
    {
        $url = trim(html_entity_decode($url, ENT_QUOTES | ENT_HTML5));
        $p = wp_parse_url($url);
        if (!is_array($p) || empty($p['host']) || !in_array(strtolower((string) ($p['scheme'] ?? '')), ['http', 'https'], true)) {
            return '';
        }
        $scheme = strtolower((string) $p['scheme']);
        $host = strtolower(trim((string) $p['host'], '[]'));
        $port = isset($p['port']) && !(($scheme === 'http' && (int) $p['port'] === 80) || ($scheme === 'https' && (int) $p['port'] === 443)) ? ':' . (int) $p['port'] : '';
        $path = (string) ($p['path'] ?? '/');
        $query = isset($p['query']) ? '?' . $p['query'] : '';

        return $scheme . '://' . $host . $port . ($path === '' ? '/' : $path) . $query;
    }

    private static function hostOf(string $normalized): string
    {
        return strtolower(trim((string) wp_parse_url($normalized, PHP_URL_HOST), '[]'));
    }

    /**
     * Keys to store or look up for one URL: the URL, and its host when it is an IP. When storing a list
     * where a front-page entry means the whole site ($rootIsHost), that entry also stores its host, unless
     * the host is a shared service. Looking up always tries the host key too.
     *
     * @return list<string>
     */
    private static function keys(string $url, bool $rootIsHost = false, bool $lookup = false): array
    {
        $n = self::normalize($url);
        if ($n === '') {
            return [];
        }
        $keys = ['u|' . $n];
        $host = self::hostOf($n);
        if (filter_var($host, FILTER_VALIDATE_IP) !== false || $lookup) {
            $keys[] = 'h|' . $host;
        } elseif ($rootIsHost && !in_array($host, self::SHARED_HOSTS, true) && (string) wp_parse_url($n, PHP_URL_PATH) === '/' && (string) wp_parse_url($n, PHP_URL_QUERY) === '') {
            $keys[] = 'h|' . $host;
        }

        return $keys;
    }

    private static function hash(string $key): string
    {
        return substr(hash('sha256', $key), 0, 16);
    }

    /** @return list<string> the links in a text, at most 50 */
    public static function links(string $text): array
    {
        if (!preg_match_all('~https?://[^\s<>"\'`\]\)\}]+~i', $text, $m)) {
            return [];
        }
        $out = [];
        foreach ($m[0] as $link) {
            $out[] = rtrim($link, '.,;:!?\'"');
            if (count($out) >= self::MAX_LINKS) {
                break;
            }
        }

        return array_values(array_unique($out));
    }

    // phpcs:disable WordPress.WP.AlternativeFunctions -- random-access reads (fseek) of a read-only index: WP_Filesystem has no seek.

    /** The first listed link in a text, or ''. */
    public static function listed(string $text, ?array $feeds = null): string
    {
        return self::find($text, $feeds)[0];
    }

    /**
     * The first listed link in a text and the list that has it, or ['', ''].
     *
     * @param list<string>|null $feeds the lists to look in, in this order; null = every list downloaded here
     * @return array{0: string, 1: string}
     */
    public static function find(string $text, ?array $feeds = null): array
    {
        $links = self::links($text);
        if ($links === []) {
            return ['', ''];
        }
        foreach ($feeds ?? array_keys(self::feeds()) as $feed) {
            $file = self::indexFile($feed);
            $fh = is_readable($file) ? fopen($file, 'rb') : false;
            if ($fh === false) {
                continue;
            }
            foreach ($links as $link) {
                foreach (self::keys($link, false, true) as $key) {
                    if (self::lookup($fh, self::hash($key))) {
                        fclose($fh);

                        return [$link, $feed];
                    }
                }
            }
            fclose($fh);
        }

        return ['', ''];
    }

    /** @param resource $fh */
    private static function lookup($fh, string $want): bool
    {
        $stat = fstat($fh);
        $count = intdiv((int) ($stat['size'] ?? 0), self::LINE);
        $lo = 0;
        $hi = $count - 1;
        while ($lo <= $hi) {
            $mid = intdiv($lo + $hi, 2);
            fseek($fh, $mid * self::LINE);
            $got = (string) fread($fh, 16);
            $cmp = strcmp($got, $want);
            if ($cmp === 0) {
                return true;
            }
            if ($cmp < 0) {
                $lo = $mid + 1;
            } else {
                $hi = $mid - 1;
            }
        }

        return false;
    }

    // phpcs:enable WordPress.WP.AlternativeFunctions

    /**
     * The sorted index from an export (CSV or one URL per line): the first http(s) field of each line.
     *
     * @return array{index: string, count: int}
     */
    public static function buildIndex(string $export, bool $rootIsHost = false): array
    {
        $hashes = [];
        foreach (preg_split('/\r\n|\r|\n/', $export) ?: [] as $line) {
            $line = trim($line);
            if ($line === '' || $line[0] === '#') {
                continue;
            }
            $url = '';
            foreach (str_getcsv($line, ',', '"', '\\') as $field) {
                $field = trim((string) $field);
                if (preg_match('~^https?://~i', $field) === 1) {
                    $url = $field;
                    break;
                }
            }
            foreach ($url !== '' ? self::keys($url, $rootIsHost) : [] as $key) {
                $hashes[self::hash($key)] = true;
            }
        }
        $list = array_keys($hashes);
        sort($list, SORT_STRING);

        return ['index' => $list === [] ? '' : implode("\n", $list) . "\n", 'count' => count($list)];
    }

    /** The twice-daily download of every list switched on. */
    public static function updateAll(): void
    {
        foreach (self::activeFeeds() as $feed) {
            self::update($feed);
        }
    }

    /** Downloads one list and replaces its index. Returns '' or the error. */
    public static function update(string $feed = self::URLHAUS): string
    {
        $list = self::feed($feed);
        if ($list === null) {
            return 'unknown list';
        }
        [$body, $error] = $list->download();
        if ($error !== '') {
            return self::fail($error, $feed);
        }

        return self::store($feed, self::buildIndex($body, $list->rootIsHost()));
    }

    /**
     * Replaces a list's index and notes when its content last changed (for «stale»).
     *
     * @param array{index: string, count: int} $built
     */
    private static function store(string $feed, array $built): string
    {
        if ($built['count'] === 0) {
            return self::fail('empty list', $feed);
        }
        $file = self::indexFile($feed);
        if (!wp_mkdir_p(dirname($file))) {
            return self::fail('folder', $feed);
        }
        $part = $file . '.part';
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- index next to the uploads
        // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- atomic replace, so a lookup never reads half an index.
        if (@file_put_contents($part, $built['index']) === false || !@rename($part, $file)) {
            wp_delete_file($part);

            return self::fail('folder', $feed);
        }
        $old = get_option(self::stateOption($feed), []);
        $old = is_array($old) ? $old : [];
        $sha = sha1($built['index']);
        $changed = ($old['sha'] ?? '') === $sha && (int) ($old['changed'] ?? 0) > 0 ? (int) $old['changed'] : time();
        update_option(self::stateOption($feed), ['updated' => time(), 'count' => $built['count'], 'error' => '', 'changed' => $changed, 'sha' => $sha], false);

        return '';
    }

    /** Switching a list off removes its index, so nothing is matched against it any more. */
    public static function forget(string $feed): void
    {
        wp_delete_file(self::indexFile($feed));
    }

    private static function fail(string $error, string $feed = self::URLHAUS): string
    {
        $option = self::stateOption($feed);
        $s = get_option($option, []);
        $s = is_array($s) ? $s : [];
        $s['error'] = $error;
        update_option($option, $s, false);

        return $error;
    }

    /**
     * @param int|string|\WP_Error $approved
     * @param array<string, mixed> $data
     * @return int|string|\WP_Error
     */
    public static function comment($approved, $data)
    {
        $data = is_array($data) ? $data : [];
        if (is_wp_error($approved) || in_array($approved, ['spam', 'trash'], true) || is_user_logged_in()) {
            return $approved;
        }
        [$link, $feed] = self::find((string) ($data['comment_content'] ?? '') . ' ' . (string) ($data['comment_author_url'] ?? ''), self::activeFeedsOrAll());
        if ($link === '') {
            return $approved;
        }
        if (!self::verified($feed)) {
            // Not verified: an administrator decides. The comment waits for moderation.
            self::log($feed . ':comment', $link, $feed, false);

            return 0;
        }
        self::log($feed . ':comment', $link, $feed);

        return 'spam';
    }

    /**
     * Verified lists: the message is not delivered.
     *
     * @param null|bool $return
     * @param array<string, mixed> $atts
     * @return null|bool
     */
    public static function mail($return, array $atts)
    {
        if ($return !== null || is_user_logged_in() || MailHold::context() === '') {
            return $return;
        }
        [$link, $feed] = self::find(self::mailText($atts), self::split(true));
        if ($link === '') {
            return $return;
        }
        self::log($feed . ':form', $link, $feed);

        // The sender sees the usual "sent": a script learns nothing. Nothing is delivered.
        return true;
    }

    /**
     * Lists that are not verified: the message is delivered with a warning on top, once. A link that a
     * verified list also has is left to mail(), which drops the message.
     *
     * @param array<string, mixed> $atts
     * @return array<string, mixed>
     */
    public static function warn($atts)
    {
        if (!is_array($atts) || is_user_logged_in() || MailHold::context() === '' || is_array($atts['message'] ?? null)) {
            return $atts;
        }
        $text = self::mailText($atts);
        if (self::find($text, self::split(true))[0] !== '') {
            return $atts;
        }
        [$link, $feed] = self::find($text, self::split(false));
        if ($link === '') {
            return $atts;
        }
        $list = self::feed($feed);
        $name = $list !== null ? $list->name() : $feed;
        /* translators: 1: name of the list, such as TweetFeed, 2: the link */
        $notice = sprintf(__('Draco Insomnis: %1$s lists a link in this message as malicious (%2$s). That list is not verified, so the message was delivered: check the link before you open it.', 'draco-insomnis'), $name, self::defang($link));
        $message = (string) ($atts['message'] ?? '');
        if (str_contains($message, $notice) || str_contains($message, esc_html($notice))) {
            return $atts; // held by the form check and sent again: warned already
        }
        $html = preg_match('~<(html|body|p|br|div|table)\b~i', $message) === 1;
        $atts['message'] = $html
            ? '<p style="padding:8px 12px;border-left:4px solid #b45309;background:#fffbeb">' . esc_html($notice) . '</p>' . $message
            : $notice . "\n\n" . $message;
        self::log($feed . ':form', $link, $feed, false);

        return $atts;
    }

    /** A link that cannot be clicked by mistake in the warning: hxxp, and [.] before the last label. */
    public static function defang(string $link): string
    {
        $link = (string) preg_replace('~^http~i', 'hxxp', $link);

        return (string) preg_replace('~\.([a-z0-9-]+)(?=[:/]|$)~i', '[.]$1', $link, 1);
    }

    /** @param array<string, mixed> $atts */
    private static function mailText(array $atts): string
    {
        $message = is_array($atts['message'] ?? null) ? implode(' ', $atts['message']) : (string) ($atts['message'] ?? '');

        return (string) ($atts['subject'] ?? '') . ' ' . $message;
    }

    /**
     * The lists to look in for one kind of action: verified or not, among those switched on (or, when
     * none is, as the tests do by adding the filters by hand, among every list downloaded here).
     *
     * @return list<string>
     */
    private static function split(bool $verified): array
    {
        $out = [];
        foreach (self::activeFeedsOrAll() ?? array_keys(self::feeds()) as $id) {
            if (self::verified($id) === $verified) {
                $out[] = $id;
            }
        }

        return $out;
    }

    /**
     * The lists switched on; when none is (the filters were added by hand, as the tests do), every
     * list downloaded here.
     *
     * @return list<string>|null
     */
    private static function activeFeedsOrAll(): ?array
    {
        $feeds = self::activeFeeds();

        return $feeds === [] ? null : $feeds;
    }

    private static function log(string $endpoint, string $link, string $feed = self::URLHAUS, bool $stopped = true): void
    {
        $ip = Guard::clientIp();
        Store::log($ip, $ip, $endpoint, ['score' => $stopped ? 100 : 60, 'verdict' => $stopped ? 'bot' : 'doubtful', 'reasons' => [strtoupper($feed)]], substr(Input::server('HTTP_USER_AGENT'), 0, 255), [
            'url' => substr(self::normalize($link), 0, 500),
        ]);
    }
}
