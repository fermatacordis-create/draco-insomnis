<?php
declare(strict_types=1);

namespace Tests\Integration;

use DracoInsomnis\Login\Challenge;
use DracoInsomnis\Login\Recovery;

/** The recovery e-mail from a page that is not Draco's own: the same rules as the screen. */
final class RecoveryActTest extends TestCase
{
    /** Puts a known code where the e-mail put a random one, as a person reading the mail would. */
    private function code(int $userId, string $which, string $code): string
    {
        $pending = get_user_meta($userId, Recovery::META_PENDING, true);
        $this->assertIsArray($pending);
        $pending[$which] = Challenge::hash($code);
        update_user_meta($userId, Recovery::META_PENDING, $pending);

        return $code;
    }

    public function test_adding_needs_the_code_from_the_new_address(): void
    {
        $user = $this->user('customer', 'main@example.net');
        $this->assertSame('invalid', Recovery::act(new \WP_User(0), 'request', ['email' => 'rec@example.net']));
        $this->assertSame('same', Recovery::act($user, 'request', ['email' => 'main@example.net']));
        $this->assertSame('invalid', Recovery::act($user, 'request', ['email' => 'not an address']));
        $this->assertNull(Recovery::pending($user->ID));

        $this->assertSame('sent', Recovery::act($user, 'request', ['email' => 'Rec@Example.net']));
        $this->assertCount(1, $this->mailsTo('rec@example.net'));
        $pending = Recovery::pending($user->ID);
        $this->assertSame(['op' => 'set', 'email' => 'rec@example.net', 'current' => '', 'slot' => -1], array_diff_key((array) $pending, ['left' => 0]));
        $this->assertGreaterThan(0, $pending['left'] ?? 0);
        $this->assertStringNotContainsString((string) get_user_meta($user->ID, Recovery::META_PENDING, true)['new'], (string) wp_json_encode($pending), 'never the hash');

        $this->assertSame('bad', Recovery::act($user, 'confirm', ['code_new' => '000000']));
        $this->code($user->ID, 'new', '123456');
        $this->assertSame('saved', Recovery::act($user, 'confirm', ['code_new' => ' 123 456 ']), 'spaces are dropped');
        $this->assertSame(['rec@example.net'], Recovery::emails($user->ID));
        $this->assertNull(Recovery::pending($user->ID));
        $this->assertSame('dup', Recovery::act($user, 'request', ['email' => 'rec@example.net']));
    }

    public function test_replacing_needs_both_codes_and_removing_one(): void
    {
        $user = $this->user('customer', 'main@example.net');
        update_user_meta($user->ID, Recovery::META_LIST, ['old@example.net']);

        $this->assertSame('sent', Recovery::act($user, 'request', ['email' => 'new@example.net', 'slot' => 0]));
        $pending = Recovery::pending($user->ID);
        $this->assertSame('old@example.net', $pending['current'] ?? null);
        $this->assertSame(0, $pending['slot'] ?? null);
        $new = $this->code($user->ID, 'new', '111111');
        $old = $this->code($user->ID, 'old', '222222');
        $this->assertSame('bad', Recovery::act($user, 'confirm', ['code_new' => $new]), 'the new address alone is not enough');
        $this->assertSame('saved', Recovery::act($user, 'confirm', ['code_new' => $new, 'code_old' => $old]));
        $this->assertSame(['new@example.net'], Recovery::emails($user->ID));

        $this->assertSame('sent_remove', Recovery::act($user, 'remove', ['slot' => 0]));
        $this->assertSame('remove', Recovery::pending($user->ID)['op'] ?? null);
        $this->assertSame('removed', Recovery::act($user, 'remove_confirm', ['code' => $this->code($user->ID, 'new', '333333')]));
        $this->assertSame([], Recovery::emails($user->ID));
    }

    public function test_a_change_ends_after_its_tries_or_when_cancelled(): void
    {
        $user = $this->user('customer', 'main@example.net');
        $this->assertSame('sent', Recovery::act($user, 'request', ['email' => 'rec@example.net']));
        for ($i = 0; $i < 5; $i++) {
            $this->assertSame('bad', Recovery::act($user, 'confirm', ['code_new' => '000000']));
        }
        $this->assertNull(Recovery::pending($user->ID), 'no tries left: nothing to show');
        $this->assertSame('expired', Recovery::act($user, 'confirm', ['code_new' => '000000']));

        $this->assertSame('sent', Recovery::act($user, 'request', ['email' => 'rec@example.net']));
        $this->assertSame('cancelled', Recovery::act($user, 'cancel'));
        $this->assertNull(Recovery::pending($user->ID));
        $this->assertSame([], Recovery::emails($user->ID));
    }
}
