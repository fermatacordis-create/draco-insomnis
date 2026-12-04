<?php

declare(strict_types=1);

namespace DracoInsomnis\Gate;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.DB.DirectDatabaseQuery -- the plugin's own tables have no WordPress API; every value goes through prepare().

/**
 * Held submissions. A held message lives here until its sender confirms or PENDING_HOURS pass. Once it
 * is delivered or expires the body is erased; the row keeps only who sent it, for KEEP_DAYS, so the
 * sender can still be blocked. Blocks themselves live in the shield's table: one list for the site.
 */
final class Store
{
    public const PENDING_HOURS = 48;
    public const KEEP_DAYS = 90;
    /** Held without sending the confirmation: the sender came from a rented-server network. */
    public const HELD_NETWORK = 'held_net';
    /** Held without sending the confirmation: the site had already sent its hourly share. */
    public const HELD_LIMIT = 'held_limit';
    /** Every state in which a submission still waits, with or without a confirmation e-mail. */
    public const WAITING = ['pending', self::HELD_NETWORK, self::HELD_LIMIT];
    private const SCHEMA = '1';
    private const SCHEMA_OPTION = 'draco_gate_schema';

    public static function table(): string
    {
        global $wpdb;

        return $wpdb->prefix . 'draco_submissions';
    }

    public static function ensureTable(): void
    {
        if (get_option(self::SCHEMA_OPTION) === self::SCHEMA) {
            return;
        }
        global $wpdb;
        require_once ABSPATH . 'wp-admin/includes/upgrade.php';
        dbDelta('CREATE TABLE ' . self::table() . " (
            id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
            token_hash char(64) NOT NULL,
            kind varchar(12) NOT NULL,
            context varchar(24) NOT NULL,
            email varchar(190) NOT NULL,
            ip varchar(45) NOT NULL,
            user_id bigint(20) unsigned NOT NULL DEFAULT 0,
            payload longtext NULL,
            status varchar(12) NOT NULL DEFAULT 'pending',
            created_at datetime NOT NULL,
            verified_at datetime NULL,
            PRIMARY KEY  (id),
            UNIQUE KEY token_hash (token_hash),
            KEY status_created (status, created_at),
            KEY email (email)
        ) " . $wpdb->get_charset_collate() . ';');
        // Recorded only when the table really exists, so a failed creation is tried again.
        if ($wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $wpdb->esc_like(self::table()))) !== self::table()) {
            return;
        }
        update_option(self::SCHEMA_OPTION, self::SCHEMA);
    }

    /** @return array{id: int, token: string}|null */
    public static function create(string $kind, string $context, string $email, string $ip, int $userId = 0, string $status = 'pending'): ?array
    {
        global $wpdb;
        $token = bin2hex(random_bytes(32));
        $ok = $wpdb->insert(self::table(), [
            'token_hash' => hash('sha256', $token),
            'kind' => $kind,
            'context' => substr($context, 0, 24),
            'email' => strtolower($email),
            'ip' => $ip,
            'user_id' => $userId,
            'payload' => '[]',
            'status' => in_array($status, self::WAITING, true) ? $status : 'pending',
            'created_at' => current_time('mysql', true),
        ]);

        return $ok ? ['id' => (int) $wpdb->insert_id, 'token' => $token] : null;
    }

    /** @param array<string, mixed> $mail */
    public static function appendMail(int $id, array $mail): void
    {
        $row = self::find($id);
        if ($row === null) {
            return;
        }
        $mails = json_decode((string) $row['payload'], true);
        $mails = is_array($mails) ? $mails : [];
        $mails[] = $mail;
        self::setPayload($id, $mails);
    }

    /** @param array<mixed> $payload */
    public static function setPayload(int $id, array $payload): void
    {
        global $wpdb;
        $wpdb->update(self::table(), ['payload' => (string) wp_json_encode($payload)], ['id' => $id]);
    }

    /** @return array<string, mixed>|null */
    public static function find(int $id): ?array
    {
        global $wpdb;
        $row = $wpdb->get_row($wpdb->prepare("SELECT * FROM %i WHERE id = %d", self::table(), $id), ARRAY_A);

        return is_array($row) ? $row : null;
    }

    /** @return array<string, mixed>|null The submission, only while it can still be confirmed. */
    public static function findPending(string $token): ?array
    {
        global $wpdb;
        if (preg_match('/^[a-f0-9]{64}$/', $token) !== 1) {
            return null;
        }
        $row = $wpdb->get_row($wpdb->prepare(
            "SELECT * FROM %i WHERE token_hash = %s AND status = 'pending' AND created_at > %s",
            self::table(),
            hash('sha256', $token),
            gmdate('Y-m-d H:i:s', time() - self::PENDING_HOURS * 3600),
        ), ARRAY_A);

        return is_array($row) ? $row : null;
    }

    /** Only one request wins, so a double click cannot deliver a message twice. */
    public static function claim(int $id): bool
    {
        global $wpdb;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- the plugin's own table, a single-row state change
        return (bool) $wpdb->query($wpdb->prepare(
            "UPDATE %i SET status = 'verified', verified_at = %s WHERE id = %d AND status IN ('pending', %s, %s)",
            self::table(),
            current_time('mysql', true),
            $id,
            self::HELD_NETWORK,
            self::HELD_LIMIT,
        ));
    }

    /**
     * The state of some submissions, by id, for the site mail list.
     *
     * @param list<int> $ids
     * @return array<int, string>
     */
    public static function statuses(array $ids): array
    {
        global $wpdb;
        $ids = array_values(array_unique(array_filter(array_map('intval', $ids))));
        if ($ids === [] || get_option(self::SCHEMA_OPTION) !== self::SCHEMA) {
            return [];
        }
        // One range on the primary key (the mail list holds 50 messages at most), then only the ids asked for.
        $rows = (array) $wpdb->get_results($wpdb->prepare(
            'SELECT id, status FROM %i WHERE id BETWEEN %d AND %d',
            self::table(),
            min($ids),
            max($ids),
        ), ARRAY_A);
        $out = [];
        foreach ($rows as $row) {
            if (in_array((int) $row['id'], $ids, true)) {
                $out[(int) $row['id']] = (string) $row['status'];
            }
        }

        return $out;
    }

    public static function erasePayload(int $id): void
    {
        global $wpdb;
        $wpdb->update(self::table(), ['payload' => null], ['id' => $id]);
    }

    /** @return list<array<string, mixed>> */
    public static function recent(int $limit = 50): array
    {
        global $wpdb;

        return (array) $wpdb->get_results($wpdb->prepare(
            "SELECT id, kind, context, email, ip, status, created_at, verified_at FROM %i ORDER BY id DESC LIMIT %d",
            self::table(),
            $limit,
        ), ARRAY_A);
    }

    /** Unconfirmed messages are erased; old rows disappear. */
    public static function cleanup(): void
    {
        global $wpdb;
        $wpdb->query($wpdb->prepare(
            "UPDATE %i SET status = 'expired', payload = NULL WHERE status IN ('pending', %s, %s) AND created_at < %s",
            self::table(),
            self::HELD_NETWORK,
            self::HELD_LIMIT,
            gmdate('Y-m-d H:i:s', time() - self::PENDING_HOURS * 3600),
        ));
        $wpdb->query($wpdb->prepare("DELETE FROM %i WHERE created_at < %s", self::table(), gmdate('Y-m-d H:i:s', time() - self::KEEP_DAYS * 86400)));
    }

    /** Empties the submissions list. Active blocks are kept in the shield table. */
    public static function clear(): void
    {
        global $wpdb;
        $wpdb->query($wpdb->prepare('DELETE FROM %i', self::table()));
    }
}
