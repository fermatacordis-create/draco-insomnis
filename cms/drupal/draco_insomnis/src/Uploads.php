<?php

declare(strict_types=1);

namespace Drupal\draco_insomnis;

use DracoInsomnis\Core\UploadsLock;

/**
 * The public files folder: Drupal core already writes a .htaccess there that keeps PHP from running, so
 * Draco writes nothing; it only asks, with harmless requests, whether the server obeys it. nginx does
 * not read .htaccess, and then the site needs a server rule. Checked from cron every 30 days and from
 * the settings page.
 */
final class Uploads {

  public const STATE = 'draco_insomnis.uploads';
  private const EVERY = 30 * 86400;

  /** @return array<string, string> folder => URL */
  public static function dirs(): array {
    $path = \Drupal::service('file_system')->realpath('public://');
    if (!is_string($path) || $path === '' || !is_dir($path)) {
      return [];
    }
    return [$path => rtrim(\Drupal::service('file_url_generator')->generateAbsoluteString('public://'), '/') . '/'];
  }

  public static function check(): string {
    $dirs = self::dirs();
    try {
      $state = $dirs === [] ? UploadsLock::NO_WRITE : UploadsLock::verify($dirs, [UploadsLock::class, 'status']);
    }
    catch (\Throwable $e) {
      $state = UploadsLock::NO_WRITE;
    }
    \Drupal::state()->set(self::STATE, ['state' => $state, 'at' => time()]);
    return $state;
  }

  /** @return array{state: string, at: int}|null */
  public static function state(): ?array {
    $s = \Drupal::state()->get(self::STATE);
    return is_array($s) ? ['state' => (string) ($s['state'] ?? ''), 'at' => (int) ($s['at'] ?? 0)] : NULL;
  }

  public static function due(int $now): bool {
    $s = self::state();
    return $s === NULL || $now - $s['at'] > self::EVERY;
  }

}
