<?php

/**
 * @package     Draco Insomnis for Joomla
 * @copyright   (C) 2026 Notorius Vision
 * @license     GNU General Public License version 2 or later
 */

namespace Notorius\Plugin\System\DracoInsomnis;

use DracoInsomnis\Core\AdminWatch;
use Joomla\CMS\Access\Access;
use Joomla\CMS\Factory;
use Joomla\CMS\Language\Text;
use Joomla\Database\DatabaseInterface;

\defined('_JEXEC') or die;

/**
 * An e-mail to the site's address as soon as an account can administer the whole site (a group with
 * core.admin, Super Users by default): when Joomla saves a user, and every 10 minutes on a request,
 * which also finds one written straight into the database. On by default (param admin_alert).
 */
final class NewAdmin
{
    private const KEY = 'admins:';
    private const KEEP = 10 * 365 * 86400;

    /** @return array<int, array{name: string, email: string}> */
    public static function admins(): array
    {
        $db = Factory::getContainer()->get(DatabaseInterface::class);
        $query = method_exists($db, 'createQuery') ? $db->createQuery() : $db->getQuery(true);
        $groups = array_map('intval', (array) $db->setQuery($query->select($db->quoteName('id'))->from($db->quoteName('#__usergroups')))->loadColumn());
        $admin = array_values(array_filter($groups, static fn (int $g): bool => Access::checkGroup($g, 'core.admin') === true));
        if ($admin === []) {
            return [];
        }
        $query = method_exists($db, 'createQuery') ? $db->createQuery() : $db->getQuery(true);
        $query->select('DISTINCT ' . implode(', ', $db->quoteName(['u.id', 'u.username', 'u.email'])))
            ->from($db->quoteName('#__users', 'u'))
            ->join('INNER', $db->quoteName('#__user_usergroup_map', 'm') . ' ON ' . $db->quoteName('m.user_id') . ' = ' . $db->quoteName('u.id'))
            ->whereIn($db->quoteName('m.group_id'), $admin);
        $out = [];
        foreach ((array) $db->setQuery($query)->loadAssocList() as $row) {
            $out[(int) $row['id']] = ['name' => (string) $row['username'], 'email' => (string) $row['email']];
        }

        return $out;
    }

    /** At most every 10 minutes. */
    public static function timer(JoomlaHost $host, bool $enabled): void
    {
        $at = (int) (Store::recall(self::KEY . 'at') ?? 0);
        if (time() - $at < AdminWatch::EVERY) {
            return;
        }
        Store::remember(self::KEY . 'at', (string) time(), self::KEEP);
        self::check($host, $enabled, true);
    }

    public static function check(JoomlaHost $host, bool $enabled, bool $timer): void
    {
        try {
            $admins = self::admins();
            $kept = self::kept();
            $new = AdminWatch::added($kept, array_keys($admins));
            if (AdminWatch::changed($kept, array_keys($admins))) {
                self::keep(AdminWatch::encode(array_keys($admins)));
            }
            if (!$enabled) {
                return;
            }
            foreach ($new as $id) {
                self::tell($host, $admins[$id], $timer);
            }
        } catch (\Throwable $e) {
            unset($e); // never breaks the request it runs in
        }
    }

    /** Joomla's cache table keeps 255 characters a value: the list goes in pieces. */
    private static function kept(): ?string
    {
        $n = (int) (Store::recall(self::KEY . 'n') ?? 0);
        if ($n < 1) {
            return null;
        }
        $out = '';
        for ($i = 0; $i < $n; $i++) {
            $out .= Store::recall(self::KEY . $i) ?? '';
        }

        return $out;
    }

    private static function keep(string $value): void
    {
        $parts = AdminWatch::chunks($value);
        foreach ($parts as $i => $part) {
            Store::remember(self::KEY . $i, $part, self::KEEP);
        }
        Store::remember(self::KEY . 'n', (string) count($parts), self::KEEP);
    }

    /** @param array{name: string, email: string} $admin */
    private static function tell(JoomlaHost $host, array $admin, bool $timer): void
    {
        $cli = PHP_SAPI === 'cli';
        $actor = '';
        if (!$timer && !$cli) {
            $user = Factory::getApplication()->getIdentity();
            if ($user && !$user->guest) {
                $actor = $user->username . ' (' . $user->email . ')';
            }
        }
        $by = AdminWatch::by($actor, $cli, $timer);
        $request = JoomlaHost::request();
        $ip = $cli || $timer ? '' : $request->via($host);
        (new Store())->log($ip !== '' ? $ip : '0.0.0.0', $cli || $timer ? '0.0.0.0' : $request->remote(), 'admin:new', ['score' => 0, 'verdict' => 'human', 'reasons' => ['admin']], '', [
            'user' => $admin['name'], 'email' => $admin['email'], 'by' => $by, 'actor' => $actor,
        ]);
        if (Store::bump('admin_new_mail_' . gmdate('Ymd'), 86400) > AdminWatch::PER_DAY) {
            return;
        }
        Factory::getApplication()->getLanguage()->load('plg_system_dracoinsomnis', JPATH_ADMINISTRATOR);
        $who = match ($by) {
            'user' => Text::sprintf('PLG_SYSTEM_DRACOINSOMNIS_ADMIN_NEW_BY_USER', $actor),
            'cli' => Text::_('PLG_SYSTEM_DRACOINSOMNIS_ADMIN_NEW_BY_CLI'),
            'timer' => Text::_('PLG_SYSTEM_DRACOINSOMNIS_ADMIN_NEW_BY_TIMER'),
            default => Text::_('PLG_SYSTEM_DRACOINSOMNIS_ADMIN_NEW_BY_NOBODY'),
        };
        $site = (string) Factory::getApplication()->get('sitename');
        $lines = [
            Text::sprintf('PLG_SYSTEM_DRACOINSOMNIS_ADMIN_NEW_INTRO', $admin['name'], $admin['email'], $site, $who),
            '',
            Text::sprintf('PLG_SYSTEM_DRACOINSOMNIS_ADMIN_NEW_WHEN', gmdate('Y-m-d H:i:s')),
        ];
        if ($ip !== '') {
            $lines[] = Text::sprintf('PLG_SYSTEM_DRACOINSOMNIS_ADMIN_NEW_FROM', $ip);
        }
        $lines[] = '';
        $lines[] = Text::_('PLG_SYSTEM_DRACOINSOMNIS_ADMIN_NEW_TAIL');
        JoomlaHost::mail(sprintf('[%s] %s', $site, Text::_('PLG_SYSTEM_DRACOINSOMNIS_ADMIN_NEW_TITLE')), implode("\n", $lines), 'admin');
    }
}
