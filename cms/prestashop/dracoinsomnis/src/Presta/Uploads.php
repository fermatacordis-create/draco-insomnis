<?php
/**
 * @author    Notorius Vision
 * @license   GPL-2.0-or-later
 */

declare(strict_types=1);

namespace DracoInsomnis\Presta;

use DracoInsomnis\Core\UploadsLock;

if (!defined('_PS_VERSION_')) {
    exit;
}

/**
 * PHP never runs from the shop's media folders: img/ (products, categories, logo) and upload/ (files
 * customers attach to a product). On by default; written on install, on update and when the switch is
 * saved, and undone by itself if the server does not obey or the shop stops answering.
 */
final class Uploads
{
    /** @return array<string, string> folder => URL */
    public static function dirs(): array
    {
        $base = rtrim(\Context::getContext()->shop->getBaseURL(true), '/') . '/';
        $dirs = [rtrim(_PS_IMG_DIR_, '/') => $base . 'img/'];
        if (is_dir(_PS_UPLOAD_DIR_)) {
            $dirs[rtrim(_PS_UPLOAD_DIR_, '/')] = $base . 'upload/';
        }

        return $dirs;
    }

    public static function enabled(): bool
    {
        return Settings::get(Settings::UPLOADS) !== '0';
    }

    /** Writes or removes the sections as the switch says, and keeps the result. */
    public static function apply(): string
    {
        try {
            $backups = self::backups();
            if (!self::enabled()) {
                $state = UploadsLock::unlock(self::dirs(), $backups);
            } else {
                $base = rtrim(\Context::getContext()->shop->getBaseURL(true), '/') . '/';
                $logo = (string) \Configuration::get('PS_LOGO');
                $picture = $logo !== '' && is_file(_PS_IMG_DIR_ . $logo) ? $base . 'img/' . $logo : '';
                $state = UploadsLock::lock(self::dirs(), [UploadsLock::class, 'status'], $base, $picture, $backups);
            }
        } catch (\Throwable $e) {
            $state = UploadsLock::NO_WRITE;
        }
        Settings::set(Settings::UPLOADS_STATE, (string) json_encode(['state' => $state, 'at' => time()]));

        return $state;
    }

    /** @return array{state: string, at: int} */
    public static function state(): array
    {
        $s = json_decode(Settings::get(Settings::UPLOADS_STATE), true);

        return is_array($s) ? ['state' => (string) ($s['state'] ?? ''), 'at' => (int) ($s['at'] ?? 0)] : ['state' => '', 'at' => 0];
    }

    /** Takes the sections away (uninstall). */
    public static function remove(): void
    {
        try {
            UploadsLock::unlock(self::dirs(), self::backups());
        } catch (\Throwable $e) {
            unset($e);
        }
    }

    /** Copies of the replaced .htaccess files, in var/, closed to the web. */
    private static function backups(): string
    {
        $dir = _PS_ROOT_DIR_ . '/var/draco-insomnis';
        if (!is_dir($dir)) {
            @mkdir($dir, 0700, true);
        }
        if (is_dir($dir) && !is_file($dir . '/.htaccess')) {
            @file_put_contents($dir . '/.htaccess', "Require all denied\n");
        }

        return is_dir($dir) ? $dir : '';
    }
}
