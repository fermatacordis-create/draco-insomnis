<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

/**
 * Where a change Vigía finds comes from (docs/adr/0024, points 1 and 4), without WordPress.
 *
 * The files decide, not only the clock: a change is «confirmed» when the record of operations
 * (Guardia\Changes) has that operation, on that target, confirmed by a person, and what is on the site is
 * still what it left. When in doubt it is «unconfirmed», which means «check it», not «attack».
 */
final class Origin
{
    public const CONFIRMED = 'confirmed';
    public const OFFICIAL = 'official';
    public const DECLARED = 'declared';
    public const PERSON = 'person';
    public const UNCONFIRMED = 'unconfirmed';
    public const BEFORE = 'before';
    /** The operation is recorded but its result could not be read yet: looked at again in the next scan. */
    public const CHECKING = 'checking';

    /** A recorded operation: its result is not read yet, or it is complete. */
    public const PENDING = 'pending';
    public const DONE = 'done';

    /** Code and accounts. Texts, scheduled tasks, pages and what the web shows have no origin. */
    public const KINDS = [Diff::ADMIN, Diff::PLUGIN, Diff::VERSION, Diff::CORE, Diff::PLUGIN_FILE, Diff::THEME_FILE, Diff::MU_PLUGIN, Diff::DROPIN, Diff::CRITICAL, Diff::UPLOAD_PHP];

    /** «version|core»: the installed WordPress; «version|theme/<slug>»: an installed theme. */
    public const CORE_ID = Diff::VERSION . '|core';
    private const THEME = 'theme/';

    public static function applies(string $kind): bool
    {
        return in_array($kind, self::KINDS, true);
    }

    /** Kinds that say «new» or «another version», a note unless nobody confirmed it. */
    public static function raisable(string $kind): bool
    {
        return in_array($kind, [Diff::PLUGIN, Diff::VERSION], true);
    }

    /** A new plugin or theme and a version nobody confirmed are at least medium. Nothing is ever lowered. */
    public static function severity(string $kind, string $origin, string $severity): string
    {
        return $origin === self::UNCONFIRMED && $severity === Diff::INFO && self::raisable($kind) ? Diff::MEDIUM : $severity;
    }

    /**
     * The kind and target of the operations that could explain an item; two empty strings when none can.
     *
     * @return array{0: string, 1: string}
     */
    public static function target(string $id): array
    {
        $key = Diff::keyOf($id);
        $folder = strstr($key, '/', true);
        switch (Diff::kindOf($id)) {
            case Diff::ADMIN:
                return ['user', $key];
            case Diff::PLUGIN:
                return ['plugin', $folder === false ? $key : $folder];
            case Diff::PLUGIN_FILE:
                return $folder === false ? ['', ''] : ['plugin', $folder];
            case Diff::THEME_FILE:
                return $folder === false ? ['', ''] : ['theme', $folder];
            case Diff::VERSION:
                return str_starts_with($key, self::THEME) ? ['theme', substr($key, strlen(self::THEME))] : ['core', 'wordpress'];
        }

        return ['', ''];
    }

    public static function themeId(string $slug): string
    {
        return Diff::VERSION . '|' . self::THEME . $slug;
    }

    /**
     * The origin of one event, and the recorded operation it rests on (0: none).
     *
     * @param array{id: string, event: string, fp: string} $e
     * @param string $was the fingerprint before (the version, for a plugin or theme)
     * @param list<array<string, mixed>> $rows the operations on its target since it was last looked at, newest first, only trusted ones
     * @param array{digest: string|null, file: string, official: bool, org: bool} $now what is on the site: the
     *     target's digest (null: no time to read it), the file's SHA-256, whether every file matches the
     *     official copy, and whether there is one to compare with
     * @return array{0: string, 1: int}
     */
    public static function decide(array $e, string $was, array $rows, array $now): array
    {
        $kind = Diff::kindOf($e['id']);
        if (!self::applies($kind) || ($kind === Diff::ADMIN && $e['event'] === Diff::CHANGED)) {
            return ['', 0]; // an administrator's new e-mail address is not one of the recorded operations
        }
        $version = $e['event'] === Diff::CHANGED && self::raisable($kind);
        $down = $version && $was !== '' && version_compare($e['fp'], $was, '<');
        $official = $version && !$down && $now['official'];
        $row = self::row($e, $rows);
        if ($row !== null) {
            $match = self::matches($kind, $row, $rows, $now);
            if ($match === null && !$official) {
                return [self::CHECKING, (int) $row['id']];
            }
            $from = $match === true ? self::from($kind, $row, $official, $down, $now['org']) : self::UNCONFIRMED;
            if ($from !== self::UNCONFIRMED) {
                return [$from, (int) $row['id']];
            }
        }

        return [$official ? self::OFFICIAL : self::UNCONFIRMED, 0];
    }

    /**
     * The newest operation that would explain the event.
     *
     * @param array{id: string, event: string, fp: string} $e
     * @param list<array<string, mixed>> $rows
     * @return array<string, mixed>|null
     */
    private static function row(array $e, array $rows): ?array
    {
        $kind = Diff::kindOf($e['id']);
        $key = Diff::keyOf($e['id']);
        foreach ($rows as $r) {
            $op = (string) $r['op'];
            if ($op === 'delete') {
                return null; // it was taken away afterwards: nothing before that explains that it is here
            }
            $put = in_array($op, ['install', 'update'], true);
            $found = match ($kind) {
                Diff::ADMIN => $op === 'role',
                // Running a plugin that was not running needs its own operation, not only the files.
                Diff::PLUGIN => $e['event'] === Diff::CHANGED ? $put : $op === 'activate',
                Diff::VERSION => $put,
                // A saved edit speaks for its own file only.
                Diff::PLUGIN_FILE => $put || ($op === 'edit' && (string) $r['detail'] === $key),
                Diff::THEME_FILE => $put || ($op === 'edit' && $r['target'] . '/' . $r['detail'] === $key),
                default => false,
            };
            if (!$found) {
                continue;
            }
            $other = $put && self::raisable($kind) && $r['state'] !== self::PENDING && (string) $r['version_after'] !== $e['fp'];

            return $other ? null : $r;
        }

        return null;
    }

    /**
     * Whether what is on the site is what the operation left. Null: not known yet.
     *
     * @param array<string, mixed> $row
     * @param list<array<string, mixed>> $rows
     * @param array{digest: string|null, file: string, official: bool, org: bool} $now
     */
    private static function matches(string $kind, array $row, array $rows, array $now): ?bool
    {
        if ($row['state'] === self::PENDING) {
            return null;
        }
        if ($row['kind'] === 'core') {
            return true; // its version is the one in place; its files are compared one by one
        }
        if ($row['op'] === 'edit') {
            return $row['file_sha'] !== '' && $row['file_sha'] === $now['file'];
        }
        // Later operations on the same target (it was activated, a file was edited) can leave another digest:
        // the newest one is what has to be there now. Not for one file: a later operation on something else
        // would cover a file touched in between, so the operation that put it there has to match by itself.
        $last = in_array($kind, [Diff::PLUGIN_FILE, Diff::THEME_FILE], true) ? $row : $rows[0];
        if ($last['state'] === self::PENDING || $now['digest'] === null) {
            return null;
        }

        return $last['state'] === self::DONE && $last['digest'] !== '' && $last['digest'] === $now['digest'];
    }

    /** @param array<string, mixed> $row */
    private static function from(string $kind, array $row, bool $official, bool $down, bool $org): string
    {
        if ($row['confirmed_with'] !== '') {
            return self::CONFIRMED;
        }
        if ($down) {
            return self::UNCONFIRMED;
        }
        if ($row['via'] === 'cli') {
            return self::DECLARED; // always listed
        }
        if ($official) {
            return self::OFFICIAL;
        }
        if ($row['via'] === 'cron') {
            // There is an official copy, and this file is not it.
            return in_array($kind, [Diff::PLUGIN_FILE, Diff::THEME_FILE], true) && $org ? self::UNCONFIRMED : self::DECLARED;
        }

        return (int) $row['user_id'] > 0 ? self::PERSON : self::UNCONFIRMED;
    }

    /** Changes that «It was me» can close. */
    public static function closable(string $origin): bool
    {
        return in_array($origin, [self::UNCONFIRMED, self::DECLARED, self::PERSON], true);
    }

    /** What the e-mail lists first: what nobody answered for; then what was done unasked. */
    public static function rank(string $origin): int
    {
        return match ($origin) {
            self::PERSON => 1,
            self::DECLARED => 2,
            default => 0,
        };
    }

    /** Confirmed, or the official copy: one line in the e-mail, unless the code is dangerous. */
    public static function settled(string $origin, bool $danger): bool
    {
        return !$danger && in_array($origin, [self::CONFIRMED, self::OFFICIAL], true);
    }
}
