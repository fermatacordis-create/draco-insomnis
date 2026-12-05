<?php
/**
 * @author    Notorius Vision
 * @license   GPL-2.0-or-later
 */

declare(strict_types=1);

namespace DracoInsomnis\Presta;

use DracoInsomnis\Core\EventStore;
use DracoInsomnis\Core\Host;
use DracoInsomnis\Core\MailCheck;
use DracoInsomnis\Core\Request;
use DracoInsomnis\Core\WafRules;

if (!defined('_PS_VERSION_')) {
    exit;
}

/** The engines in src/Core, running in PrestaShop. */
final class PsHost implements Host
{
    private static ?self $instance = null;

    public static function get(): self
    {
        return self::$instance ??= new self();
    }

    /** The current request, read fresh every time. */
    public static function request(): Request
    {
        $server = static fn (string $key): string => isset($_SERVER[$key]) && is_string($_SERVER[$key]) ? $_SERVER[$key] : '';
        $method = strtoupper(self::clean($server('REQUEST_METHOD')));
        $method = $method !== '' ? $method : 'GET';
        $uri = $server('REQUEST_URI');
        $post = [];
        foreach ($_POST as $name => $value) {
            if (is_string($name) && is_string($value)) {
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

    /** One line of plain text: no tags, no control characters. */
    public static function clean(string $value): string
    {
        return trim((string) preg_replace('/[\x00-\x1F\x7F]+/', ' ', strip_tags($value)));
    }

    public function secret(): string
    {
        return Settings::secret();
    }

    public function setting(string $name): string
    {
        $value = Settings::get('DRACO_' . strtoupper($name));
        if ($name === 'geo_file' && $value === '') {
            // Public data, refreshed monthly; in var/ so module updates keep it.
            return _PS_ROOT_DIR_ . '/var/dracoinsomnis/draco-geo.bin';
        }

        return $value;
    }

    public function adminIps(): array
    {
        // Plus the addresses a person let through after a review.
        return array_values(array_unique(array_merge(Settings::adminIps(), Store::activeValues('allow'))));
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

    /**
     * Site code can change a value through the actionDracoInsomnisFilter hook, which receives the
     * name, the value by reference and the arguments.
     */
    public function filter(string $name, $value, ...$args)
    {
        \Hook::exec('actionDracoInsomnisFilter', ['name' => $name, 'value' => &$value, 'args' => $args]);

        return $value;
    }

    public function text(string $id, int $number): string
    {
        $translator = \Context::getContext()->getTranslator();
        if ($id === 'waf_block') {
            return sprintf($translator->trans('Firewall: %d attacks in 10 minutes', [], 'Modules.Dracoinsomnis.Admin'), $number);
        }

        if ($id === 'pwd_short') {
            return sprintf($translator->trans('The password must have at least %d characters.', [], 'Modules.Dracoinsomnis.Admin'), $number);
        }
        if ($id === 'pwd_breached') {
            return $translator->trans('This password appears in known data breaches, so attackers try it first. Please choose another one.', [], 'Modules.Dracoinsomnis.Admin');
        }
        if ($id === 'review_subject') {
            return sprintf($translator->trans('[%s] Someone asks you to review a firewall block', [], 'Modules.Dracoinsomnis.Admin'), (string) \Configuration::get('PS_SHOP_NAME'));
        }
        if ($id === 'review_body') {
            return $translator->trans('A visitor stopped by the firewall asks for a review. Open the Draco Insomnis module to let them through or not.', [], 'Modules.Dracoinsomnis.Admin');
        }

        return sprintf($translator->trans('Automatic: %d bot attempts in 24 h', [], 'Modules.Dracoinsomnis.Admin'), $number);
    }

    public function notifyOwner(string $subject, string $body): void
    {
        self::mail($subject, $body, 'notice');
    }

    /**
     * Sends to the shop's address through PrestaShop's own mail settings and writes the result in the
     * module's mail log. '' when PrestaShop took it, or why not. Never throws: a notice that cannot be
     * sent never breaks the visitor's request.
     */
    public static function mail(string $subject, string $body, string $kind): string
    {
        $to = (string) \Configuration::get('PS_SHOP_EMAIL');
        $error = '';
        try {
            if (self::mailVerdict() === MailCheck::OFF) {
                $error = 'the shop is set never to send mail';
            } else {
                $lang = (int) \Configuration::get('PS_LANG_DEFAULT');
                $sent = \Mail::send($lang, 'draco_notice', $subject, ['{message}' => $body], $to, null, null, null, null, null, _PS_MODULE_DIR_ . 'dracoinsomnis/mails/');
                $error = $sent ? '' : "the shop's mailer did not send it (see Advanced parameters > Logs)";
            }
        } catch (\Throwable $e) {
            $error = mb_substr($e->getMessage(), 0, 200);
        }
        try {
            Settings::set(Settings::MAIL_LOG, MailCheck::encode(MailCheck::push(MailCheck::decode(Settings::get(Settings::MAIL_LOG)), $kind, $to, $subject, $error, time())));
        } catch (\Throwable $e) {
            unset($e);
        }

        return $error;
    }

    /** How the shop sends its mail (Advanced parameters > E-mail). */
    public static function mailVerdict(): string
    {
        $method = (int) \Configuration::get('PS_MAIL_METHOD');

        return MailCheck::verdict(
            $method === 3 ? 'off' : ($method === 2 ? 'smtp' : 'mail'),
            (string) \Configuration::get('PS_MAIL_SERVER'),
            (string) \Configuration::get('PS_MAIL_SMTP_ENCRYPTION'),
            (string) \Configuration::get('PS_MAIL_USER') !== ''
        );
    }

    public function events(): EventStore
    {
        return new Store();
    }
}
