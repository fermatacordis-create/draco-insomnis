<?php

/**
 * @package     Draco Insomnis for Joomla
 * @copyright   (C) 2026 Notorius Vision
 * @license     GNU General Public License version 2 or later
 */

namespace Notorius\Plugin\System\DracoInsomnis\Field;

use DracoInsomnis\Core\MailCheck;
use Joomla\CMS\Form\FormField;
use Joomla\CMS\Language\Text;
use Joomla\CMS\Session\Session;
use Notorius\Plugin\System\DracoInsomnis\JoomlaHost;

\defined('_JEXEC') or die;

/**
 * Site mail: Joomla keeps its own SMTP settings (Global Configuration > Server). Here, whether they are
 * likely to reach an inbox, a test through them, and what Draco itself sent.
 */
final class DracomailField extends FormField
{
    protected $type = 'Dracomail';

    protected function getLabel()
    {
        return '';
    }

    protected function getInput()
    {
        $h = static fn (string $s): string => htmlspecialchars($s, ENT_QUOTES, 'UTF-8');
        [$class, $key] = match (JoomlaHost::mailVerdict()) {
            MailCheck::SMTP => ['success', 'PLG_SYSTEM_DRACOINSOMNIS_MAIL_SMTP'],
            MailCheck::SMTP_PLAIN => ['danger', 'PLG_SYSTEM_DRACOINSOMNIS_MAIL_SMTP_PLAIN'],
            MailCheck::OFF => ['danger', 'PLG_SYSTEM_DRACOINSOMNIS_MAIL_OFF'],
            default => ['warning', 'PLG_SYSTEM_DRACOINSOMNIS_MAIL_LOCAL'],
        };
        $test = 'index.php?' . http_build_query(['option' => 'com_ajax', 'group' => 'system', 'plugin' => 'dracoinsomnis', 'format' => 'raw', 'action' => 'mailtest', Session::getFormToken() => 1]);
        $html = '<div id="draco-mail"><h3 class="mt-4">' . $h(Text::_('PLG_SYSTEM_DRACOINSOMNIS_MAIL_LABEL')) . '</h3>'
            . '<div class="alert alert-' . $class . '">' . $h(Text::_($key)) . '</div>'
            . '<p><a class="btn btn-secondary" id="draco-mail-test" href="' . $h($test) . '">' . $h(Text::_('PLG_SYSTEM_DRACOINSOMNIS_MAIL_TEST')) . '</a> '
            . '<a class="btn btn-link" href="index.php?option=com_config#page-server">' . $h(Text::_('PLG_SYSTEM_DRACOINSOMNIS_MAIL_SETTINGS')) . '</a><br>'
            . '<small class="text-muted">' . $h(Text::_('PLG_SYSTEM_DRACOINSOMNIS_MAIL_TEST_HELP')) . '</small></p>'
            . '<h4>' . $h(Text::_('PLG_SYSTEM_DRACOINSOMNIS_MAIL_LOG')) . '</h4>';
        $rows = JoomlaHost::mailLog();
        if ($rows === []) {
            return $html . '<p>' . $h(Text::_('PLG_SYSTEM_DRACOINSOMNIS_MAIL_NONE')) . '</p></div>';
        }
        $html .= '<table class="table table-sm"><thead><tr><th>' . $h(Text::_('PLG_SYSTEM_DRACOINSOMNIS_MAIL_WHEN')) . '</th><th>' . $h(Text::_('PLG_SYSTEM_DRACOINSOMNIS_MAIL_TO')) . '</th><th>'
            . $h(Text::_('PLG_SYSTEM_DRACOINSOMNIS_MAIL_SUBJECT')) . '</th><th>' . $h(Text::_('PLG_SYSTEM_DRACOINSOMNIS_MAIL_RESULT')) . '</th></tr></thead><tbody>';
        foreach ($rows as $r) {
            $html .= '<tr><td>' . $h(gmdate('Y-m-d H:i', $r['at'])) . ' UTC</td><td>' . $h($r['to']) . '</td><td>' . $h($r['subject']) . '</td><td>'
                . ($r['error'] === ''
                    ? '<span class="badge bg-success">' . $h(Text::_('PLG_SYSTEM_DRACOINSOMNIS_MAIL_SENT')) . '</span>'
                    : '<span class="badge bg-danger">' . $h(Text::_('PLG_SYSTEM_DRACOINSOMNIS_MAIL_NOT_SENT')) . '</span> <small>' . $h($r['error']) . '</small>')
                . '</td></tr>';
        }

        return $html . '</tbody></table></div>';
    }
}
