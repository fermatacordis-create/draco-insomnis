<?php

/**
 * @package     Draco Insomnis for Joomla
 * @copyright   (C) 2026 Notorius Vision
 * @license     GNU General Public License version 2 or later
 */

namespace Notorius\Plugin\System\DracoInsomnis\Field;

use DracoInsomnis\Core\UploadsLock;
use Joomla\CMS\Form\FormField;
use Joomla\CMS\Language\Text;
use Joomla\CMS\Session\Session;
use Notorius\Plugin\System\DracoInsomnis\Uploads;

\defined('_JEXEC') or die;

/** What the last check of the media folder found, and a button to check (and write) again. */
final class DracouploadsField extends FormField
{
    protected $type = 'Dracouploads';

    protected function getLabel()
    {
        return '';
    }

    protected function getInput()
    {
        $h = static fn (string $s): string => htmlspecialchars($s, ENT_QUOTES, 'UTF-8');
        $s = Uploads::state();
        [$class, $key] = match ($s['state'] ?? '') {
            UploadsLock::OK => ['success', 'PLG_SYSTEM_DRACOINSOMNIS_UPLOADS_OK'],
            UploadsLock::OFF => ['warning', 'PLG_SYSTEM_DRACOINSOMNIS_UPLOADS_OFF'],
            UploadsLock::NOT_EFFECTIVE => ['danger', 'PLG_SYSTEM_DRACOINSOMNIS_UPLOADS_NOT_EFFECTIVE'],
            UploadsLock::NO_WRITE => ['danger', 'PLG_SYSTEM_DRACOINSOMNIS_UPLOADS_NO_WRITE'],
            UploadsLock::SITE_DOWN, UploadsLock::MEDIA_DOWN => ['danger', 'PLG_SYSTEM_DRACOINSOMNIS_UPLOADS_DOWN'],
            default => ['info', 'PLG_SYSTEM_DRACOINSOMNIS_UPLOADS_UNKNOWN'],
        };
        $folder = array_values(Uploads::dirs())[0];
        $link = 'index.php?' . http_build_query(['option' => 'com_ajax', 'group' => 'system', 'plugin' => 'dracoinsomnis', 'format' => 'raw', 'action' => 'uploads', Session::getFormToken() => 1]);

        return '<div id="draco-uploads" class="alert alert-' . $class . '"><p class="mb-2">' . $h(Text::sprintf($key, $folder)) . ($s !== null && $s['at'] > 0 ? ' <small>(' . $h(gmdate('Y-m-d H:i', $s['at'])) . ' UTC)</small>' : '') . '</p>'
            . '<a class="btn btn-secondary btn-sm" id="draco-uploads-check" href="' . $h($link) . '">' . $h(Text::_('PLG_SYSTEM_DRACOINSOMNIS_UPLOADS_CHECK')) . '</a></div>';
    }
}
