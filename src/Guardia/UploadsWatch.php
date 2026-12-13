<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

/**
 * A new PHP file in the media folder is looked at within the hour, not at the next scan (up to 12 hours
 * later). Every hour Draco lists the PHP files in uploads, only their names, for a few seconds at most.
 * If one is not among those the last scan saw, the scan starts now, and it reports, e-mails and, with
 * «Block web shells by itself», blocks as always. Nothing is moved or deleted here.
 *
 * Only once there is a baseline and Vigía scans by itself. When the last scan could not list every file
 * (more than Inventory::MAX_UPLOAD_FILES), it waits for the scans instead: it would start one every time.
 */
final class UploadsWatch
{
    public const HOOK = 'draco_guardia_uploads_watch';
    public const OPTION = 'draco_guardia_uploads_watch';
    /** Seconds of listing, at most: a folder this slow to list is left to the scans. */
    private const BUDGET = 5.0;
    /** The same new files start a scan again only after this long (the scan may have found them and stopped). */
    private const AGAIN = 3 * HOUR_IN_SECONDS;

    public static function register(): void
    {
        add_action(self::HOOK, [self::class, 'run']);
        add_action('init', [self::class, 'schedule']);
    }

    private static function wanted(): bool
    {
        $last = Scanner::last();

        return Scanner::autoEnabled() && $last !== null && empty($last['truncated']);
    }

    public static function schedule(): void
    {
        $wanted = self::wanted();
        $next = wp_next_scheduled(self::HOOK);
        if ($wanted && $next === false) {
            wp_schedule_event(time() + 15 * MINUTE_IN_SECONDS, 'hourly', self::HOOK);
        } elseif (!$wanted && $next !== false) {
            wp_clear_scheduled_hook(self::HOOK);
        }
    }

    public static function run(): void
    {
        if (!self::wanted() || Scanner::inProgress()) {
            return;
        }
        $listed = self::list();
        if ($listed === null) {
            return; // too slow or unreadable: the scans will read it
        }
        $new = self::unseen($listed, Store::known());
        $state = get_option(self::OPTION, []);
        $state = is_array($state) ? $state : [];
        if ($new === []) {
            update_option(self::OPTION, ['at' => time(), 'new' => 0] + $state, false);

            return;
        }
        $sig = hash('sha256', implode("\n", $new));
        if (($state['sig'] ?? '') === $sig && (int) ($state['scan'] ?? 0) > time() - self::AGAIN) {
            return;
        }
        update_option(self::OPTION, ['at' => time(), 'new' => count($new), 'sig' => $sig, 'scan' => time()], false);
        Scanner::tick();
    }

    /**
     * The files listed that the last scan did not see there (or saw gone), at most 50.
     *
     * @param list<string>                         $listed paths under uploads
     * @param array<string, array{state: string}> $known  Store::known()
     * @return list<string>
     */
    public static function unseen(array $listed, array $known): array
    {
        $out = [];
        foreach ($listed as $rel) {
            $was = $known[Diff::UPLOAD_PHP . '|' . $rel] ?? null;
            if ($was === null || $was['state'] === Diff::MISSING) {
                $out[] = $rel;
                if (count($out) >= 50) {
                    break;
                }
            }
        }

        return $out;
    }

    /** @return list<string>|null the PHP files under uploads; null when it took too long or could not be read */
    private static function list(): ?array
    {
        $up = wp_upload_dir(null, false);
        $base = untrailingslashit(wp_normalize_path((string) $up['basedir']));
        if ($base === '' || !is_dir($base)) {
            return [];
        }
        $deadline = microtime(true) + self::BUDGET;
        $out = [];
        try {
            $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($base, \FilesystemIterator::SKIP_DOTS));
            foreach ($it as $f) {
                if (microtime(true) > $deadline || count($out) >= Inventory::MAX_UPLOAD_FILES) {
                    return null;
                }
                if ($f->isFile() && preg_match(UploadsRules::PHP_NAME, $f->getFilename()) === 1) {
                    $out[] = ltrim(substr(wp_normalize_path($f->getPathname()), strlen($base)), '/');
                }
            }
        } catch (\Throwable) {
            return null;
        }

        return $out;
    }
}
