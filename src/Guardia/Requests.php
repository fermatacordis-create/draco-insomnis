<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

defined('ABSPATH') || exit;

/**
 * «Ask another administrator before what cannot be undone» (docs/adr/0004), on WordPress: the
 * setting, the open requests, the e-mail to the other administrators, and running an approved request.
 *
 * Off by default, and it can only be switched on with two administrators or more. While it is on,
 * deleting a quarantined file for good, removing someone's administrator rights and switching the
 * setting off wait for another administrator; when Draco's two-step login applies to that person,
 * approving also asks for a code sent to their e-mail. The action runs at the approval, with both names
 * in Draco's log.
 */
final class Requests
{
    public const OPTION_ON = 'draco_guardia_two_admins';
    public const OPTION = 'draco_guardia_requests';

    public const REQUESTED = 'requested';
    public const APPROVED = 'approved';
    public const FAILED = 'failed';
    public const WITHDRAWN = 'withdrawn';

    public static function on(): bool
    {
        return get_option(self::OPTION_ON, 'no') === 'yes';
    }

    public static function admins(): int
    {
        return count(get_users(['role' => 'administrator', 'fields' => 'ID', 'number' => 100]));
    }

    public static function needed(string $action): bool
    {
        return Approval::needed(self::on(), self::admins(), $action);
    }

    /** @return array<string, array<string, mixed>> the open requests, newest first */
    public static function all(): array
    {
        $all = Approval::prune((array) get_option(self::OPTION, []), time());
        uasort($all, static fn (array $a, array $b): int => (int) $b['at'] <=> (int) $a['at']);

        return $all;
    }

    /** Opens a request and tells the other administrators. */
    public static function ask(string $action, string $subject, string $label, \WP_User $by): string
    {
        $id = bin2hex(random_bytes(6));
        [$all, $res] = Approval::open(self::all(), $id, $action, $subject, (int) $by->ID, time(), $label);
        if ($res !== Approval::OK) {
            return $res;
        }
        update_option(self::OPTION, $all, false);
        self::log('guardia:request', ['action' => $action, 'subject' => $label !== '' ? $label : $subject, 'user' => (int) $by->ID]);
        self::mail($action, $label, $by);

        return self::REQUESTED;
    }

    /** The one who asked, or another administrator, takes a request back. */
    public static function withdraw(string $id, \WP_User $by): string
    {
        $all = self::all();
        if (!isset($all[$id])) {
            return Approval::GONE;
        }
        update_option(self::OPTION, Approval::withdraw($all, $id, time()), false);
        self::log('guardia:withdraw', ['action' => (string) $all[$id]['action'], 'subject' => (string) $all[$id]['label'], 'asked_by' => (int) $all[$id]['by'], 'user' => (int) $by->ID]);

        return self::WITHDRAWN;
    }

    /**
     * Another administrator approves: first press sends their code when Draco's two-step login applies
     * to them, the second one (with the code) runs the action.
     */
    public static function approve(string $id, \WP_User $by, string $code): string
    {
        $all = self::all();
        if (!isset($all[$id])) {
            return Approval::GONE;
        }
        if ((int) $all[$id]['by'] === (int) $by->ID) {
            return Approval::OWN;
        }
        if (Confirm::needed($by)) {
            if ($code === '') {
                return Confirm::send($by, 'guardia_approve', $id);
            }
            $checked = Confirm::check($by, 'guardia_approve', $id, $code);
            if ($checked !== Confirm::OK) {
                return $checked;
            }
        }
        [$left, $res, $req] = Approval::approve(self::all(), $id, (int) $by->ID, time());
        if ($res !== Approval::OK || $req === null) {
            return $res;
        }
        update_option(self::OPTION, $left, false);
        $done = self::execute($req, $by);
        self::log('guardia:approved', ['action' => (string) $req['action'], 'subject' => (string) $req['label'], 'asked_by' => (int) $req['by'], 'user' => (int) $by->ID, 'result' => $done]);

        return $done === Quarantine::OK ? self::APPROVED : self::FAILED;
    }

    /** @param array<string, mixed> $req */
    private static function execute(array $req, \WP_User $approver): string
    {
        switch ((string) $req['action']) {
            case Remediation::DELETE:
                return Quarantine::delete((string) $req['subject'], (int) $approver->ID);
            case Remediation::REVOKE_ADMIN:
                return Switches::run((int) $req['subject'], Remediation::REVOKE_ADMIN, (int) $approver->ID);
            case Approval::SWITCH_OFF:
                update_option(self::OPTION_ON, 'no', false);

                return Quarantine::OK;
        }

        return Quarantine::NOT_ALLOWED;
    }

    public static function actionLabel(string $action): string
    {
        $labels = [
            Remediation::DELETE => __('Delete for good', 'draco-insomnis'),
            Remediation::REVOKE_ADMIN => __('Remove administrator rights', 'draco-insomnis'),
            Approval::SWITCH_OFF => __('Stop asking another administrator', 'draco-insomnis'),
        ];

        return $labels[$action] ?? $action;
    }

    private static function mail(string $action, string $label, \WP_User $by): void
    {
        $site = wp_specialchars_decode((string) get_bloginfo('name'), ENT_QUOTES);
        $title = __('An administrator asks for your approval', 'draco-insomnis');
        /* translators: 1: name of the administrator, 2: site name */
        $intro = sprintf(__('%1$s asked Guardia, on %2$s, for something that cannot be undone. It only happens if another administrator approves it in Integrity within 24 hours.', 'draco-insomnis'), (string) $by->display_name, $site);
        $what = self::actionLabel($action) . ($label !== '' ? ' · ' . $label : '');
        $tail = __('If you do not know why, do not approve it: reject it, and check who has access to the site.', 'draco-insomnis');
        $url = admin_url('admin.php?page=' . Admin::SLUG . '#draco-requests');
        foreach (get_users(['role' => 'administrator', 'exclude' => [(int) $by->ID], 'number' => 20]) as $u) {
            \DracoInsomnis\Mail\Template::send((string) $u->user_email, sprintf('[%s] %s', $site, $title), $intro . "\n\n" . $what . "\n\n" . $tail . "\n\n" . $url, $title, [$intro, $what], [
                'tone' => 'orange', 'url' => $url, 'button' => __('Open Integrity', 'draco-insomnis'), 'after' => [$tail],
            ]);
        }
    }

    /** @param array<string, scalar> $fields */
    private static function log(string $event, array $fields): void
    {
        \DracoInsomnis\Shield\Store::ensureTables();
        \DracoInsomnis\Shield\Store::log('0.0.0.0', '0.0.0.0', $event, ['score' => 0, 'verdict' => 'human', 'reasons' => ['guardia']], '', $fields + ['seal' => Seal::short(Store::seal())]);
    }
}
