<?php

declare(strict_types=1);

namespace Drupal\draco_insomnis\Plugin\Mail;

use Drupal\Core\Mail\MailFormatHelper;
use Drupal\Core\Mail\MailInterface;
use Drupal\draco_insomnis\Mail as DracoMail;

/**
 * The site's mail through the mailbox set in Draco Insomnis → Site mail. Plain text, like core's own.
 *
 * @Mail(
 *   id = "draco_smtp",
 *   label = @Translation("Draco SMTP"),
 *   description = @Translation("Sends the site's mail through a real mailbox (Draco Insomnis).")
 * )
 *
 * Annotation only: the #[Mail] attribute needs `new` in its arguments (PHP 8.1), and every PHP file of the
 * repository must still parse in PHP 8.0. Drupal 10.3 and 11 discover both.
 */
final class DracoSmtpMail implements MailInterface {

  public function format(array $message): array {
    $message['body'] = MailFormatHelper::wrapMail(MailFormatHelper::htmlToText(implode("\n\n", array_map('strval', (array) $message['body']))));
    return $message;
  }

  public function mail(array $message): bool {
    $to = array_values(array_filter(array_map('trim', explode(',', (string) ($message['to'] ?? '')))));
    // "Name <address>" → address.
    $to = array_map(static fn (string $t): string => preg_match('/<([^>]+)>/', $t, $m) === 1 ? $m[1] : $t, $to);
    $reply = (string) ($message['reply-to'] ?? $message['headers']['Reply-To'] ?? '');
    $from = (string) ($message['from'] ?? '');
    if ($reply === '' && filter_var($from, FILTER_VALIDATE_EMAIL) !== FALSE && strtolower((string) strrchr($from, '@')) !== strtolower((string) strrchr(DracoMail::from(), '@'))) {
      $reply = $from;
    }
    $error = DracoMail::send($to, (string) ($message['subject'] ?? ''), (string) ($message['body'] ?? ''), $reply, (string) ($message['id'] ?? 'site'));
    if ($error !== '') {
      \Drupal::logger('draco_insomnis')->error('Mail not sent through the mailbox: @error', ['@error' => $error]);
    }
    return $error === '';
  }

}
