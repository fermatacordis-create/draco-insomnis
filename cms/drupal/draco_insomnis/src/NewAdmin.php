<?php

declare(strict_types=1);

namespace Drupal\draco_insomnis;

use DracoInsomnis\Core\AdminWatch;
use Drupal\user\Entity\Role;

/**
 * An e-mail to the site's address as soon as an account becomes an administrator (user 1, or a role
 * marked «Is admin»): when Drupal saves a user, and every 10 minutes on a request, which also finds
 * one written straight into the database. On by default (admin_alert).
 */
final class NewAdmin {

  public const STATE = 'draco_insomnis.admins';
  private const AT = 'draco_insomnis.admins_at';

  public static function enabled(): bool {
    return \Drupal::config('draco_insomnis.settings')->get('admin_alert') !== FALSE;
  }

  /** @return array<int, array{name: string, email: string}> */
  public static function admins(): array {
    $roles = array_keys(array_filter(Role::loadMultiple(), static fn (Role $role): bool => $role->isAdmin()));
    $query = \Drupal::entityQuery('user')->accessCheck(FALSE);
    $or = $query->orConditionGroup()->condition('uid', 1);
    if ($roles !== []) {
      $or->condition('roles', $roles, 'IN');
    }
    $ids = $query->condition($or)->execute();
    $out = [];
    foreach (\Drupal::entityTypeManager()->getStorage('user')->loadMultiple($ids) as $user) {
      $out[(int) $user->id()] = ['name' => (string) $user->getAccountName(), 'email' => (string) $user->getEmail()];
    }
    return $out;
  }

  /** At most every 10 minutes, from any request and from cron. */
  public static function timer(): void {
    $state = \Drupal::state();
    if (time() - (int) $state->get(self::AT, 0) < AdminWatch::EVERY) {
      return;
    }
    $state->set(self::AT, time());
    self::check(TRUE);
  }

  public static function check(bool $timer): void {
    try {
      $admins = self::admins();
      $raw = \Drupal::state()->get(self::STATE);
      $kept = is_string($raw) ? $raw : NULL;
      $new = AdminWatch::added($kept, array_keys($admins));
      if (AdminWatch::changed($kept, array_keys($admins))) {
        \Drupal::state()->set(self::STATE, AdminWatch::encode(array_keys($admins)));
      }
      if (!self::enabled()) {
        return;
      }
      foreach ($new as $id) {
        self::tell($admins[$id], $timer);
      }
    }
    catch (\Throwable $e) {
      // Never breaks the request it runs in.
    }
  }

  /** @param array{name: string, email: string} $admin */
  private static function tell(array $admin, bool $timer): void {
    $cli = PHP_SAPI === 'cli';
    $actor = '';
    $current = \Drupal::currentUser();
    if (!$timer && $current->isAuthenticated()) {
      $actor = $current->getAccountName() . ' (' . $current->getEmail() . ')';
    }
    $by = AdminWatch::by($actor, $cli, $timer);
    $host = DrupalHost::get();
    $request = DrupalHost::request(\Drupal::request());
    $ip = $cli || $timer ? '' : $request->via($host);
    (new Store())->log($ip !== '' ? $ip : '0.0.0.0', $cli || $timer ? '0.0.0.0' : $request->remote(), 'admin:new', ['score' => 0, 'verdict' => 'human', 'reasons' => ['admin']], '', [
      'user' => $admin['name'], 'email' => $admin['email'], 'by' => $by, 'actor' => $actor,
    ]);
    if (Store::bump('admin_new_mail_' . gmdate('Ymd'), 86400) > AdminWatch::PER_DAY) {
      return;
    }
    $who = match ($by) {
      'user' => sprintf((string) t('by %s, logged in'), $actor),
      'cli' => (string) t("from the server's command line"),
      'timer' => (string) t("found by Draco's periodic check: it was not made through the site's own screens (perhaps straight in the database)"),
      default => (string) t('with nobody logged in'),
    };
    $site = (string) \Drupal::config('system.site')->get('name');
    $lines = [
      sprintf((string) t('%1$s (%2$s) became an administrator of %3$s, %4$s.'), $admin['name'], $admin['email'], $site, $who),
      '',
      sprintf((string) t('When: %s UTC'), gmdate('Y-m-d H:i:s')),
    ];
    if ($ip !== '') {
      $lines[] = sprintf((string) t('From the address: %s'), $ip);
    }
    $lines[] = '';
    $lines[] = (string) t('If you or another administrator did this, there is nothing to do. If not, take its administrator rights away at once and change your password.');
    $host->notifyOwner(sprintf('[%s] %s', $site, (string) t('A new administrator')), implode("\n", $lines));
  }

}
