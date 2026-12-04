<?php

declare(strict_types=1);

namespace DracoInsomnis\Gate;

use DracoInsomnis\Core\NetList;
use DracoInsomnis\Mail\Log;
use DracoInsomnis\Mail\Template;
use DracoInsomnis\Shield\Guard;
use DracoInsomnis\Shield\Store as Counters;

defined('ABSPATH') || exit;

/**
 * The confirmation mail and the limits on sending it.
 *
 * It never carries anything the visitor typed: anyone can write a stranger's address in a form, and
 * this mail must not become a way to send them text. The limits stop it being used to flood a mailbox.
 */
final class Mailer
{
    private const MAX_PER_IP_HOUR = 5;
    private const MAX_PER_EMAIL_DAY = 3;
    /** Confirmations the whole site sends in an hour; more are held without e-mail. */
    public const MAX_SITE_HOUR = 20;
    private static bool $sending = false;

    public static function isSending(): bool
    {
        return self::$sending;
    }

    /** Counts this attempt and says whether it may go ahead. */
    public static function allow(string $email, string $ip): bool
    {
        $perIp = self::count('draco_gate_ip_' . md5($ip), HOUR_IN_SECONDS);
        $perEmail = self::count('draco_gate_em_' . md5(strtolower($email)), DAY_IN_SECONDS);

        return $perIp <= self::MAX_PER_IP_HOUR && $perEmail <= self::MAX_PER_EMAIL_DAY;
    }

    /**
     * Why the confirmation must not be sent for this submission, or '' when it may.
     *
     * Bots write strangers' addresses in forms, so every confirmation they cause lands in the inbox
     * of someone who asked for nothing, and the site's mail starts to look like spam. Submissions from
     * rented-server networks, and those over the site's hourly share, are kept without sending
     * anything: the visitor sees the same answer, and the owner can still deliver a real one.
     */
    public static function holdReason(string $ip): string
    {
        if ($ip !== '' && NetList::contains(Guard::nets(), $ip)) {
            return Store::HELD_NETWORK;
        }
        $perHour = (int) apply_filters('draco_insomnis_gate_mails_per_hour', self::MAX_SITE_HOUR);
        if ($perHour > 0 && self::count('draco_gate_site_' . gmdate('YmdH'), HOUR_IN_SECONDS + 60) > $perHour) {
            return Store::HELD_LIMIT;
        }

        return '';
    }

    private static function count(string $key, int $ttl): int
    {
        return Counters::bump($key, $ttl);
    }

    public static function verifyUrl(string $token): string
    {
        return add_query_arg(['action' => Verify::ACTION, 't' => $token], admin_url('admin-ajax.php'));
    }

    /** @param int $id The submission, so the site mail list can show whether it was confirmed. */
    public static function send(string $email, string $token, string $kind, int $id = 0): bool
    {
        $site = wp_specialchars_decode((string) get_bloginfo('name'), ENT_QUOTES);
        $url = self::verifyUrl($token);
        $hours = Store::PENDING_HOURS;
        if ($kind === 'user') {
            /* translators: %s: site name */
            $subject = sprintf(__('Confirm your account at %s', 'draco-insomnis'), $site);
            /* translators: %s: site name */
            $intro = sprintf(__('We received a request to create an account at %s with this address.', 'draco-insomnis'), $site);
            $ask = __('To activate it, open this link and press the confirm button:', 'draco-insomnis');
            /* translators: %d: hours */
            $outro = sprintf(__('The link expires in %d hours. If this wasn\'t you, ignore this email: the account will not be activated.', 'draco-insomnis'), $hours);
        } elseif ($kind === 'comment') {
            /* translators: %s: site name */
            $subject = sprintf(__('Confirm your comment at %s', 'draco-insomnis'), $site);
            /* translators: %s: site name */
            $intro = sprintf(__('We received a comment at %s with this address.', 'draco-insomnis'), $site);
            $ask = __('It has not been sent yet and nobody has seen it. To send it, open this link and press the confirm button:', 'draco-insomnis');
            /* translators: %d: hours */
            $outro = sprintf(__('The link expires in %d hours. If this wasn\'t you, ignore this email: the comment will be deleted.', 'draco-insomnis'), $hours);
        } else {
            /* translators: %s: site name */
            $subject = sprintf(__('Confirm your message to %s', 'draco-insomnis'), $site);
            /* translators: %s: site name */
            $intro = sprintf(__('We received a message sent through the form at %s with this address.', 'draco-insomnis'), $site);
            $ask = __('It has not been delivered yet. To send it, open this link and press the confirm button:', 'draco-insomnis');
            /* translators: %d: hours */
            $outro = sprintf(__('The link expires in %d hours. If this wasn\'t you, ignore this email: the message will be deleted.', 'draco-insomnis'), $hours);
        }
        $plain = $intro . "\n\n" . $ask . "\n" . $url . "\n\n" . $outro;

        self::$sending = true;
        Log::tag($id > 0 ? ['gate' => $id] : []);
        try {
            return Template::send($email, $subject, $plain, $subject, [$intro, $ask], ['url' => $url, 'button' => __('Confirm', 'draco-insomnis'), 'after' => [$outro]]);
        } finally {
            self::$sending = false;
            Log::tag([]);
        }
    }
}
