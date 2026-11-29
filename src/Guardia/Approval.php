<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

/**
 * «Ask another administrator before what cannot be undone» (docs/adr/0004), without WordPress: which
 * actions wait for a second administrator, and the life of a request (open, approve, withdraw, expire).
 *
 * Off by default. A request is approved by an administrator who did not ask for it; it runs at that
 * moment, recorded with both. A day after it was asked for, it is gone.
 */
final class Approval
{
    /** Switching the setting off is itself one of the actions that need a second administrator. */
    public const SWITCH_OFF = 'two_admins_off';
    public const ACTIONS = [Remediation::DELETE, Remediation::REVOKE_ADMIN, self::SWITCH_OFF];
    public const TTL = 86400;

    public const OK = 'ok';
    public const OWN = 'own';
    public const GONE = 'gone';
    public const DUPLICATE = 'duplicate';

    /** True when $action has to wait for another administrator. */
    public static function needed(bool $on, int $admins, string $action): bool
    {
        return $on && $admins >= 2 && in_array($action, self::ACTIONS, true);
    }

    /** The setting can only be switched on with another administrator to ask. */
    public static function canSwitchOn(int $admins): bool
    {
        return $admins >= 2;
    }

    /**
     * Opens a request; one open request per action and subject.
     *
     * @param array<string, array<string, mixed>> $requests id => request
     * @return array{0: array<string, array<string, mixed>>, 1: string} the requests and OK or DUPLICATE
     */
    public static function open(array $requests, string $id, string $action, string $subject, int $by, int $now, string $label = ''): array
    {
        $requests = self::prune($requests, $now);
        foreach ($requests as $r) {
            if ($r['action'] === $action && $r['subject'] === $subject) {
                return [$requests, self::DUPLICATE];
            }
        }
        $requests[$id] = ['action' => $action, 'subject' => $subject, 'label' => $label, 'by' => $by, 'at' => $now];

        return [$requests, self::OK];
    }

    /**
     * Whether $by may approve request $id now (the request leaves the list when the answer is OK).
     *
     * @param array<string, array<string, mixed>> $requests
     * @return array{0: array<string, array<string, mixed>>, 1: string, 2: array<string, mixed>|null}
     */
    public static function approve(array $requests, string $id, int $by, int $now): array
    {
        $requests = self::prune($requests, $now);
        $r = $requests[$id] ?? null;
        if ($r === null) {
            return [$requests, self::GONE, null];
        }
        if ((int) $r['by'] === $by) {
            return [$requests, self::OWN, null];
        }
        unset($requests[$id]);

        return [$requests, self::OK, $r];
    }

    /**
     * The one who asked, or another administrator, takes a request back (rejecting is the same thing).
     *
     * @param array<string, array<string, mixed>> $requests
     * @return array<string, array<string, mixed>>
     */
    public static function withdraw(array $requests, string $id, int $now): array
    {
        $requests = self::prune($requests, $now);
        unset($requests[$id]);

        return $requests;
    }

    /**
     * @param array<string, array<string, mixed>> $requests
     * @return array<string, array<string, mixed>> the requests not yet a day old
     */
    public static function prune(array $requests, int $now): array
    {
        return array_filter($requests, static fn ($r): bool => is_array($r) && isset($r['action'], $r['subject'], $r['by'], $r['at']) && (int) $r['at'] > $now - self::TTL);
    }
}
