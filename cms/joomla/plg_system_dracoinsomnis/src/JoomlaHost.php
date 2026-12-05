<?php

/**
 * @package     Draco Insomnis for Joomla
 * @copyright   (C) 2026 Notorius Vision
 * @license     GNU General Public License version 2 or later
 */

namespace Notorius\Plugin\System\DracoInsomnis;

use DracoInsomnis\Core\EventStore;
use DracoInsomnis\Core\Host;
use DracoInsomnis\Core\MailCheck;
use DracoInsomnis\Core\Request;
use DracoInsomnis\Core\WafRules;
use Joomla\CMS\Factory;
use Joomla\CMS\Language\Text;
use Joomla\Registry\Registry;

\defined('_JEXEC') or die;

/** The engines in lib/Core, running in Joomla. Settings are the plugin's parameters. */
final class JoomlaHost implements Host
{
    public const MODES = ['off', 'log', 'block'];

    public function __construct(private Registry $params)
    {
    }

    public function mode(string $name): string
    {
        $mode = (string) $this->params->get($name, 'off');

        return \in_array($mode, self::MODES, true) ? $mode : 'off';
    }

    public function shieldOn(): bool
    {
        return (int) $this->params->get('shield', 0) === 1;
    }

    /** One visitor request as plain values. */
    public static function request(): Request
    {
        $server = static fn (string $key): string => isset($_SERVER[$key]) && \is_string($_SERVER[$key]) ? $_SERVER[$key] : '';
        $method = strtoupper(self::clean($server('REQUEST_METHOD')));
        $method = $method !== '' ? $method : 'GET';
        $uri = $server('REQUEST_URI');
        $post = [];
        foreach ($_POST as $name => $value) {
            if (\is_string($name) && \is_string($value)) {
                $post[$name] = self::clean($value);
            }
        }

        return new Request(
            $method,
            rawurldecode((string) parse_url($uri, PHP_URL_PATH)),
            urldecode((string) parse_url($uri, PHP_URL_QUERY)),
            WafRules::flatten(array_merge($_GET, $method === 'POST' ? $_POST : [])),
            $post,
            self::clean($server('HTTP_USER_AGENT')),
            $server('HTTP_USER_AGENT'),
            self::clean($server('REMOTE_ADDR')),
            self::clean($server('HTTP_CF_CONNECTING_IP')),
            self::clean($server('HTTP_X_FORWARDED_FOR')),
            self::clean((string) filter_var($server('HTTP_REFERER'), FILTER_SANITIZE_URL)),
        );
    }

    public static function clean(string $value): string
    {
        return trim((string) preg_replace('/[\x00-\x1F\x7F]+/', ' ', strip_tags($value)));
    }

    /** Derived from the site's own secret in configuration.php: nothing extra to store. */
    public function secret(): string
    {
        return hash('sha256', 'draco-insomnis|' . (string) Factory::getApplication()->get('secret'));
    }

    public function setting(string $name): string
    {
        $value = $this->params->get($name, '');
        if ($name === 'geo_file' && (!\is_string($value) || $value === '')) {
            // Public data, refreshed monthly; outside the plugin folder so updates keep it.
            return JPATH_ROOT . '/media/plg_system_dracoinsomnis/draco-geo.bin';
        }

        return \is_scalar($value) ? (string) $value : '';
    }

    public function adminIps(): array
    {
        // Plus the addresses a person let through after a review.
        return array_values(array_unique(array_merge(self::storedAdminIps(), Store::activeValues('allow'))));
    }

    /** @return list<string> */
    private static function storedAdminIps(): array
    {
        $list = json_decode((string) Store::recall('draco_admin_ips'), true);

        return \is_array($list) ? array_values(array_filter($list, 'is_string')) : [];
    }

    /** The last ten addresses administrators worked from: never blocked, never limited. */
    public function rememberAdminIp(string $ip): void
    {
        $list = self::storedAdminIps();
        if (($list[0] ?? null) === $ip) {
            return;
        }
        $list = \array_slice(array_values(array_unique(array_merge([$ip], $list))), 0, 10);
        Store::remember('draco_admin_ips', (string) json_encode($list), 10 * 365 * 86400);
    }

    public function bump(string $key, int $ttl): int
    {
        return Store::bump($key, $ttl);
    }

    public function recall(string $key): ?string
    {
        return Store::recall($key);
    }

    public function remember(string $key, string $value, int $ttl): void
    {
        Store::remember($key, $value, $ttl);
    }

    /** Other plugins change values through the onDracoInsomnisFilter event (argument "value"). */
    public function filter(string $name, $value, ...$args)
    {
        $event = new \Joomla\Event\Event('onDracoInsomnisFilter', ['name' => $name, 'value' => $value, 'args' => $args]);
        Factory::getApplication()->getDispatcher()->dispatch('onDracoInsomnisFilter', $event);

        return $event->getArgument('value', $value);
    }

    public function text(string $id, int $number): string
    {
        if ($id === 'pwd_short') {
            return Text::sprintf('PLG_SYSTEM_DRACOINSOMNIS_PWD_SHORT', $number);
        }
        if ($id === 'pwd_breached') {
            return Text::_('PLG_SYSTEM_DRACOINSOMNIS_PWD_BREACHED');
        }
        if ($id === 'review_subject') {
            return Text::sprintf('PLG_SYSTEM_DRACOINSOMNIS_REVIEW_SUBJECT', (string) \Joomla\CMS\Factory::getApplication()->get('sitename'));
        }
        if ($id === 'review_body') {
            return Text::_('PLG_SYSTEM_DRACOINSOMNIS_REVIEW_BODY') . "\n\n" . \Joomla\CMS\Uri\Uri::root() . 'administrator/index.php?option=com_plugins&view=plugins&filter[folder]=system&filter[search]=draco';
        }

        return Text::sprintf($id === 'waf_block' ? 'PLG_SYSTEM_DRACOINSOMNIS_WAF_BLOCK' : 'PLG_SYSTEM_DRACOINSOMNIS_AUTO_BLOCK', $number);
    }

    public function notifyOwner(string $subject, string $body): void
    {
        self::mail($subject, $body, 'notice');
    }

    /**
     * Sends to the site's address through Joomla's own mail settings and writes the result in the
     * plugin's mail log. '' when Joomla took it, or why not. Never throws: a notice that cannot be sent
     * never breaks the visitor's request.
     */
    public static function mail(string $subject, string $body, string $kind): string
    {
        $to = '';
        try {
            $app = Factory::getApplication();
            $to = (string) $app->get('mailfrom');
            if (self::mailVerdict() === MailCheck::OFF) {
                $error = 'Joomla is set never to send mail';
            } else {
                $mailer = Factory::getContainer()->get(\Joomla\CMS\Mail\MailerFactoryInterface::class)->createMailer();
                $mailer->addRecipient($to);
                $mailer->setSubject($subject);
                $mailer->setBody($body);
                $sent = $mailer->Send();
                $error = $sent === true ? '' : "Joomla's mailer did not send it";
            }
        } catch (\Throwable $e) {
            $error = mb_substr($e->getMessage(), 0, 200);
        }
        try {
            self::logMail($kind, $to, $subject, $error);
        } catch (\Throwable $e) {
            unset($e);
        }

        return $error;
    }

    /** How the site sends its mail (Global Configuration > Server > Mail). */
    public static function mailVerdict(): string
    {
        $app = Factory::getApplication();
        if (!(int) $app->get('mailonline', 1)) {
            return MailCheck::OFF;
        }

        return MailCheck::verdict(
            (string) $app->get('mailer', 'mail'),
            (string) $app->get('smtphost', ''),
            (string) $app->get('smtpsecure', 'none'),
            (int) $app->get('smtpauth', 0) === 1
        );
    }

    /**
     * The log lives in the plugin's small cache table: one row per message (values up to 255 bytes),
     * twenty rows in turn, for 90 days.
     */
    private static function logMail(string $kind, string $to, string $subject, string $error): void
    {
        $slot = ((int) (Store::recall('mail:next') ?? 0)) % MailCheck::LOG_SIZE;
        $row = ['at' => time(), 'kind' => $kind, 'to' => mb_substr($to, 0, 60), 'subject' => mb_substr($subject, 0, 80), 'error' => mb_substr($error, 0, 90)];
        $json = (string) json_encode($row, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        while (strlen($json) > 255 && ($row['error'] !== '' || $row['subject'] !== '')) {
            $row['error'] = mb_substr($row['error'], 0, max(0, mb_strlen($row['error']) - 10));
            $row['subject'] = $row['error'] === '' ? mb_substr($row['subject'], 0, max(0, mb_strlen($row['subject']) - 10)) : $row['subject'];
            $json = (string) json_encode($row, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        }
        Store::remember('mail:' . $slot, $json, 90 * 86400);
        Store::remember('mail:next', (string) ($slot + 1), 90 * 86400);
    }

    /** @return list<array{at: int, kind: string, to: string, subject: string, error: string}> */
    public static function mailLog(): array
    {
        $rows = [];
        for ($i = 0; $i < MailCheck::LOG_SIZE; $i++) {
            $one = MailCheck::decode('[' . (Store::recall('mail:' . $i) ?? '') . ']');
            if ($one !== []) {
                $rows[] = $one[0];
            }
        }
        usort($rows, static fn (array $a, array $b): int => $b['at'] <=> $a['at']);

        return $rows;
    }

    public function events(): EventStore
    {
        return new Store();
    }
}
