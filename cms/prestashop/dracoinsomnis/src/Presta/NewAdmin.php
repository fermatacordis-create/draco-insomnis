<?php
/**
 * @author    Notorius Vision
 * @license   GPL-2.0-or-later
 */

declare(strict_types=1);

namespace DracoInsomnis\Presta;

use DracoInsomnis\Core\AdminWatch;

if (!defined('_PS_VERSION_')) {
    exit;
}

/**
 * An e-mail to the shop's address as soon as an employee becomes SuperAdmin: when PrestaShop saves an
 * employee (who did it is known) and every 10 minutes on a request, which also finds one written
 * straight into the database. On by default; the event is logged even past 20 e-mails a day.
 */
final class NewAdmin
{
    public static function enabled(): bool
    {
        return Settings::get(Settings::ADMIN_ALERT) !== '0';
    }

    /** @return array<int, array{name: string, email: string}> SuperAdmin employees */
    public static function admins(): array
    {
        $rows = \Db::getInstance()->executeS('SELECT id_employee, firstname, lastname, email FROM `' . _DB_PREFIX_ . 'employee` WHERE id_profile = ' . (int) _PS_ADMIN_PROFILE_);
        $out = [];
        foreach (is_array($rows) ? $rows : [] as $row) {
            $out[(int) $row['id_employee']] = ['name' => trim($row['firstname'] . ' ' . $row['lastname']), 'email' => (string) $row['email']];
        }

        return $out;
    }

    /** At most every 10 minutes, from any request. */
    public static function timer(): void
    {
        if (time() - (int) Settings::get(Settings::ADMINS_AT) < AdminWatch::EVERY) {
            return;
        }
        Settings::set(Settings::ADMINS_AT, (string) time());
        self::check(true);
    }

    /** Compares the SuperAdmins now with the list kept; tells about each new one. */
    public static function check(bool $timer): void
    {
        try {
            $admins = self::admins();
            $raw = Settings::get(Settings::ADMINS);
            $kept = $raw !== '' ? $raw : null;
            $new = AdminWatch::added($kept, array_keys($admins));
            if (AdminWatch::changed($kept, array_keys($admins))) {
                Settings::set(Settings::ADMINS, AdminWatch::encode(array_keys($admins)));
            }
            if (!self::enabled()) {
                return;
            }
            foreach ($new as $id) {
                self::tell($admins[$id], $timer);
            }
        } catch (\Throwable $e) {
            unset($e); // never breaks the request it runs in
        }
    }

    /** @param array{name: string, email: string} $admin */
    private static function tell(array $admin, bool $timer): void
    {
        $context = \Context::getContext();
        $cli = PHP_SAPI === 'cli';
        $actor = '';
        if (!$timer && isset($context->employee) && \Validate::isLoadedObject($context->employee)) {
            $actor = trim($context->employee->firstname . ' ' . $context->employee->lastname) . ' (' . $context->employee->email . ')';
        }
        $by = AdminWatch::by($actor, $cli, $timer);
        $request = PsHost::request();
        $ip = $cli || $timer ? '' : $request->via(PsHost::get());
        (new Store())->log($ip !== '' ? $ip : '0.0.0.0', $cli || $timer ? '0.0.0.0' : $request->remote(), 'admin:new', ['score' => 0, 'verdict' => 'human', 'reasons' => ['admin']], '', [
            'user' => $admin['name'], 'email' => $admin['email'], 'by' => $by, 'actor' => $actor,
        ]);
        if (Store::bump('admin_new_mail_' . gmdate('Ymd'), 86400) > AdminWatch::PER_DAY) {
            return;
        }
        $t = static fn (string $s): string => $context->getTranslator()->trans($s, [], 'Modules.Dracoinsomnis.Admin');
        $who = match ($by) {
            'user' => sprintf($t('by %s, logged in'), $actor),
            'cli' => $t("from the server's command line"),
            'timer' => $t("found by Draco's periodic check: it was not made through the site's own screens (perhaps straight in the database)"),
            default => $t('with nobody logged in'),
        };
        $site = (string) \Configuration::get('PS_SHOP_NAME');
        $lines = [
            sprintf($t('%1$s (%2$s) became an administrator of %3$s, %4$s.'), $admin['name'], $admin['email'], $site, $who),
            '',
            sprintf($t('When: %s UTC'), gmdate('Y-m-d H:i:s')),
        ];
        if ($ip !== '') {
            $lines[] = sprintf($t('From the address: %s'), $ip);
        }
        $lines[] = '';
        $lines[] = $t('If you or another administrator did this, there is nothing to do. If not, take its administrator rights away at once and change your password.');
        PsHost::mail(sprintf('[%s] %s', $site, $t('A new administrator')), implode("\n", $lines), 'admin');
    }
}
