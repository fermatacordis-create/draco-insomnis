<?php

declare(strict_types=1);

namespace DracoInsomnis\Gate\Feeds;

defined('ABSPATH') || exit;

/**
 * One list of malicious links (docs/adr/0001, docs/adr/0007). Each list says where its terms let it run,
 * whether its entries are verified, and how to download it; LinkCheck does the rest the same way for all
 * of them (the index, the look-up, the state, the screen).
 *
 * A verified list stops what it finds: a comment goes to spam, a contact message is not delivered. A list
 * that is not verified only holds a comment for moderation and adds a warning to a contact message, so a
 * mistake in the list never loses a real message.
 */
abstract class LinkFeed
{
    /** Short id: the index file name, the log entry and the screen's form field. */
    abstract public function id(): string;

    /** The list's own name, shown as it is (a brand: never translated). */
    abstract public function name(): string;

    abstract public function enabledOption(): string;

    abstract public function stateOption(): string;

    /**
     * Downloads the list. Returns [content, ''] or ['', short error]. The error never holds the address
     * that was asked for: it may contain the owner's key.
     *
     * @return array{0: string, 1: string}
     */
    abstract public function download(): array;

    /** Whether its terms allow it where Draco runs now (bundled in a commercial product or standalone). */
    public function allowedHere(): bool
    {
        return true;
    }

    /** Entries checked by people before they are listed; false for lists gathered from open sources. */
    public function verified(): bool
    {
        return true;
    }

    /** A front-page entry stands for the whole site (lists of sites made for phishing). */
    public function rootIsHost(): bool
    {
        return false;
    }

    /** The owner's key, when the list uses one, is in wp-config.php. */
    public function hasKey(): bool
    {
        return true;
    }

    public function active(): bool
    {
        return $this->allowedHere() && get_option($this->enabledOption(), 'no') === 'yes';
    }

    /**
     * A download with the user agent the list asks for; gzip and zip are opened here.
     *
     * @param array<int, string> $codes a clearer error for some HTTP codes
     * @return array{0: string, 1: string}
     */
    protected function get(string $url, string $userAgent, array $codes = []): array
    {
        $res = wp_remote_get($url, ['timeout' => 60, 'user-agent' => $userAgent]);
        if (is_wp_error($res)) {
            return ['', 'no answer'];
        }
        $code = (int) wp_remote_retrieve_response_code($res);
        if ($code !== 200) {
            return ['', $codes[$code] ?? 'HTTP ' . $code];
        }
        $body = (string) wp_remote_retrieve_body($res);
        if (str_starts_with($body, "\x1f\x8b")) {
            $body = (string) @gzdecode($body);
        } elseif (str_starts_with($body, 'PK')) {
            $body = self::unzip($body);
        }

        return [$body, ''];
    }

    private static function unzip(string $zip): string
    {
        if (!class_exists(\ZipArchive::class)) {
            return '';
        }
        $tmp = wp_tempnam('draco-feed');
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- temporary file
        file_put_contents($tmp, $zip);
        $z = new \ZipArchive();
        $out = '';
        if ($z->open($tmp) === true) {
            $out = $z->numFiles > 0 ? (string) $z->getFromIndex(0) : '';
            $z->close();
        }
        wp_delete_file($tmp);

        return $out;
    }
}
