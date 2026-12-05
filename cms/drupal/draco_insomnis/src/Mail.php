<?php

declare(strict_types=1);

namespace Drupal\draco_insomnis;

use DracoInsomnis\Core\Smtp;
use Drupal\Core\Site\Settings;

/**
 * The site's mail through a real mailbox (Core\Smtp). Drupal core only has PHP's mail(): this is the
 * «Draco SMTP» mail plugin's engine. The password is kept encrypted (AES-256-GCM) with a key made from
 * the site's hash salt in settings.php, so a copy of the database alone cannot read it.
 *
 * It is used for all the site's mail only after a test with the same settings went through; the mail
 * system it replaced is kept and put back when it is switched off or the module is uninstalled.
 */
final class Mail {

  public const PLUGIN = 'draco_smtp';
  private const LOG = 'draco_insomnis.mail_log';
  private const LOG_SIZE = 30;

  /** @return array{host: string, port: int, secure: string, user: string, from: string, from_name: string} */
  public static function settings(): array {
    $c = \Drupal::config(DrupalHost::CONFIG);
    $secure = (string) ($c->get('smtp_secure') ?? Smtp::TLS);
    $secure = in_array($secure, [Smtp::SSL, Smtp::TLS, Smtp::NONE], TRUE) ? $secure : Smtp::TLS;
    $port = (int) ($c->get('smtp_port') ?? 0);
    return [
      'host' => trim((string) ($c->get('smtp_host') ?? '')),
      'port' => $port > 0 && $port < 65536 ? $port : ($secure === Smtp::SSL ? 465 : 587),
      'secure' => $secure,
      'user' => trim((string) ($c->get('smtp_user') ?? '')),
      'from' => trim((string) ($c->get('smtp_from') ?? '')),
      'from_name' => trim((string) ($c->get('smtp_from_name') ?? '')),
    ];
  }

  /** The sender: the address set, else the user name when it is an address, else the site's address. */
  public static function from(): string {
    $s = self::settings();
    foreach ([$s['from'], $s['user'], (string) \Drupal::config('system.site')->get('mail')] as $value) {
      if (filter_var($value, FILTER_VALIDATE_EMAIL) !== FALSE) {
        return $value;
      }
    }
    return '';
  }

  /** A fingerprint of what was tested: a change after the test needs a new test. */
  public static function fingerprint(): string {
    return hash('sha256', json_encode(self::settings() + ['pass' => (string) \Drupal::config(DrupalHost::CONFIG)->get('smtp_pass')]) ?: '');
  }

  public static function inUse(): bool {
    return \Drupal::config('system.mail')->get('interface.default') === self::PLUGIN;
  }

  public static function encrypt(string $plain): string {
    if ($plain === '' || !function_exists('openssl_encrypt')) {
      return '';
    }
    $iv = random_bytes(12);
    $tag = '';
    $cipher = openssl_encrypt($plain, 'aes-256-gcm', self::key(), OPENSSL_RAW_DATA, $iv, $tag, 'smtp', 16);
    return $cipher === FALSE ? '' : 'g1:' . base64_encode($iv . $tag . $cipher);
  }

  public static function password(): string {
    $stored = (string) \Drupal::config(DrupalHost::CONFIG)->get('smtp_pass');
    if (!str_starts_with($stored, 'g1:') || !function_exists('openssl_decrypt')) {
      return '';
    }
    $raw = base64_decode(substr($stored, 3), TRUE);
    if ($raw === FALSE || strlen($raw) <= 28) {
      return '';
    }
    $plain = openssl_decrypt(substr($raw, 28), 'aes-256-gcm', self::key(), OPENSSL_RAW_DATA, substr($raw, 0, 12), substr($raw, 12, 16), 'smtp');
    return $plain === FALSE ? '' : $plain;
  }

  private static function key(): string {
    return hash_hmac('sha256', 'draco-insomnis|smtp', Settings::getHashSalt(), TRUE);
  }

  /**
   * Sends one message. '' when the mailbox accepted it, or why not (never the password).
   *
   * @param list<string> $to
   */
  public static function send(array $to, string $subject, string $body, string $replyTo = '', string $kind = 'site'): string {
    $s = self::settings();
    $from = self::from();
    if ($s['host'] === '') {
      $error = 'no mail server';
    }
    elseif ($from === '') {
      $error = 'no sender address';
    }
    elseif ($s['user'] !== '' && self::password() === '') {
      $error = 'the saved password can no longer be read (the hash salt changed?): type it again';
    }
    else {
      $name = $s['from_name'] !== '' ? $s['from_name'] : (string) \Drupal::config('system.site')->get('name');
      // With DMARC the visible sender must be the mailbox; an address of another domain goes to Reply-To.
      $error = (new Smtp($s['host'], $s['port'], $s['secure'], $s['user'], self::password()))->send($from, $name, $to, $subject, $body, $replyTo);
    }
    self::log($kind, implode(', ', $to), $subject, $error);
    return $error;
  }

  public static function log(string $kind, string $to, string $subject, string $error): void {
    $state = \Drupal::state();
    $rows = (array) $state->get(self::LOG, []);
    array_unshift($rows, ['at' => time(), 'kind' => $kind, 'to' => mb_substr($to, 0, 190), 'subject' => mb_substr($subject, 0, 190), 'error' => mb_substr($error, 0, 240)]);
    $state->set(self::LOG, array_slice($rows, 0, self::LOG_SIZE));
  }

  /** @return list<array{at: int, kind: string, to: string, subject: string, error: string}> */
  public static function recent(): array {
    return array_values((array) \Drupal::state()->get(self::LOG, []));
  }

  /** Makes «Draco SMTP» the mail system of the whole site, keeping the one it replaces. */
  public static function useForAll(): void {
    $mail = \Drupal::configFactory()->getEditable('system.mail');
    $current = (string) $mail->get('interface.default');
    if ($current !== self::PLUGIN) {
      \Drupal::configFactory()->getEditable(DrupalHost::CONFIG)->set('smtp_previous', $current !== '' ? $current : 'php_mail')->save();
    }
    $mail->set('interface.default', self::PLUGIN)->save();
  }

  /** Puts back the mail system there was before. */
  public static function stopUsing(): void {
    if (!self::inUse()) {
      return;
    }
    $previous = (string) (\Drupal::config(DrupalHost::CONFIG)->get('smtp_previous') ?: 'php_mail');
    \Drupal::configFactory()->getEditable('system.mail')->set('interface.default', $previous === self::PLUGIN ? 'php_mail' : $previous)->save();
  }

  public static function clearLog(): void {
    \Drupal::state()->delete(self::LOG);
  }

}
