<?php

/**
 * @package     Draco Insomnis for Joomla
 * @copyright   (C) 2026 Notorius Vision
 * @license     GNU General Public License version 2 or later
 */

namespace Notorius\Plugin\System\DracoInsomnis;

use DracoInsomnis\Core\UploadsLock;
use Joomla\CMS\Component\ComponentHelper;
use Joomla\CMS\Factory;
use Joomla\CMS\Uri\Uri;

\defined('_JEXEC') or die;

/**
 * PHP never runs from the media folder (images/, or the folder set in the Media options). On by
 * default: written the first time an administrator opens the back end, when the plugin is saved, and
 * checked again every 30 days; undone by itself if the server does not obey or the site stops answering.
 */
final class Uploads
{
    private const KEY = 'uploads:state';

    /** @return array<string, string> folder => URL */
    public static function dirs(): array
    {
        // Media's two folders: pictures (image_path, «images») and other files (file_path, «files» since
        // Joomla 4). Only the ones that exist; «images» when neither does.
        $params = ComponentHelper::getParams('com_media');
        $dirs = [];
        foreach ([$params->get('image_path', 'images'), $params->get('file_path', 'images')] as $rel) {
            $rel = trim((string) $rel, '/');
            if ($rel === '' || preg_match('#^[A-Za-z0-9_./-]+$#', $rel) !== 1 || str_contains($rel, '..') || !is_dir(JPATH_ROOT . '/' . $rel)) {
                continue;
            }
            $dirs[JPATH_ROOT . '/' . $rel] = rtrim(Uri::root(), '/') . '/' . $rel . '/';
        }

        return $dirs !== [] ? $dirs : [JPATH_ROOT . '/images' => rtrim(Uri::root(), '/') . '/images/'];
    }

    /** The folders for messages: «images/, files/». */
    public static function names(): string
    {
        return implode(', ', array_map(static fn (string $dir): string => substr($dir, strlen(JPATH_ROOT) + 1) . '/', array_keys(self::dirs())));
    }

    public static function apply(bool $on): string
    {
        try {
            $backups = self::backups();
            if (!$on) {
                $state = UploadsLock::unlock(self::dirs(), $backups);
            } else {
                $state = UploadsLock::lock(self::dirs(), [UploadsLock::class, 'status'], Uri::root(), self::picture(), $backups);
            }
        } catch (\Throwable $e) {
            $state = UploadsLock::NO_WRITE;
        }
        Store::remember(self::KEY, (string) json_encode(['state' => $state, 'at' => time()]), 30 * 86400);

        return $state;
    }

    /** @return array{state: string, at: int}|null null when not checked in the last 30 days */
    public static function state(): ?array
    {
        $raw = Store::recall(self::KEY);
        $s = $raw !== null ? json_decode($raw, true) : null;

        return is_array($s) ? ['state' => (string) ($s['state'] ?? ''), 'at' => (int) ($s['at'] ?? 0)] : null;
    }

    public static function remove(): void
    {
        try {
            UploadsLock::unlock(self::dirs(), self::backups());
        } catch (\Throwable $e) {
            unset($e);
        }
    }

    /** A picture that should keep loading: Joomla's own sample banner when there, else the first image found. */
    private static function picture(): string
    {
        foreach (self::dirs() as $dir => $url) {
            foreach (glob($dir . '/{*,*/*}.{jpg,jpeg,png,webp,gif}', GLOB_BRACE) ?: [] as $file) {
                if (UploadsLock::denies(basename($file))) {
                    continue; // name.php.jpg is refused on purpose: it cannot tell whether pictures still load
                }

                return $url . ltrim(substr($file, strlen($dir)), '/');
            }
        }

        return '';
    }

    /** Copies of the replaced .htaccess, in Joomla's log folder (closed to the web). */
    private static function backups(): string
    {
        $dir = rtrim((string) Factory::getApplication()->get('log_path', JPATH_ADMINISTRATOR . '/logs'), '/') . '/draco-insomnis';

        return is_dir($dir) || @mkdir($dir, 0700, true) ? $dir : '';
    }
}
