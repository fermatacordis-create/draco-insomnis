<?php

declare(strict_types=1);

namespace DracoInsomnis;

defined('ABSPATH') || exit;

/**
 * The switches Draco reads on every visit, saved once with their defaults and loaded with WordPress's
 * other options. An option that was never saved costs a database query on each request before
 * WordPress remembers it is missing; a saved, autoloaded one costs nothing.
 *
 * The defaults here must be the ones the code reads with (tests/unit/DefaultsTest.php checks it).
 * Because they are stored, changing a default later needs an upgrade step, not just a new value.
 */
final class Defaults
{
    public const OPTION_VERSION = 'draco_defaults_version';

    /** @var array<string, string> */
    public const VALUES = [
        'draco_shield_enabled' => 'no',
        'draco_waf_enabled' => 'no',
        'draco_waf_mode' => 'log',
        'draco_waf_hide_users' => 'yes',
        'draco_waf_xmlrpc_off' => 'no',
        'draco_waf_login_limit' => 'yes',
        'draco_early' => 'no',
        'draco_bots_mode' => 'log',
        'draco_geo_mode' => 'off',
        'draco_geo_scope' => 'sensitive',
        'draco_geo_action' => 'log',
        'draco_geo_countries' => '',
        'draco_headers' => 'no',
        'draco_hsts' => 'no',
        'draco_headers_mic' => 'no',
        'draco_hide_versions' => 'no',
        'draco_securitytxt' => 'no',
        'draco_vpatch_enabled' => 'yes',
        'draco_lock_enabled' => 'no',
        'draco_cosign_enabled' => 'no',
        'draco_cosign_remember' => 'no',
        'draco_gate_enabled' => 'no',
        'draco_gate_registration' => 'yes',
        'draco_gate_comments' => 'yes',
        'draco_mfa_enabled' => 'no',
        'draco_mfa_who' => 'admins',
        'draco_mfa_optional' => 'yes',
        'draco_mfa_trust' => 'yes',
        'draco_passkey_login' => 'yes',
        'draco_stepup' => 'yes',
        'draco_stepup_minutes' => '10',
        'draco_stepup_nopasskey' => 'email',
        'draco_guardia_csp_report' => 'no',
        'draco_proxy_header' => '',
        'draco_trusted_proxies' => '',
        'draco_hosting_nets' => '',
    ];

    /** Read on every visit but saved elsewhere: only their autoload changes. */
    private const AUTOLOAD_ONLY = ['draco_admin_ips'];

    /** Once per version: on activation, and on the first visit after an update or a bundled copy. */
    public static function maybeSave(): void
    {
        if (get_option(self::OPTION_VERSION) === DRACO_INSOMNIS_VERSION) {
            return;
        }
        self::save();
    }

    public static function save(): void
    {
        foreach (self::VALUES as $name => $value) {
            // add_option() leaves a value the site already chose alone.
            add_option($name, $value, '', true);
        }
        // Sites that saved these before 0.4.4 have them with autoload off.
        if (function_exists('wp_set_option_autoload_values')) {
            wp_set_option_autoload_values(array_fill_keys(array_merge(array_keys(self::VALUES), self::AUTOLOAD_ONLY), true));
        }
        update_option(self::OPTION_VERSION, DRACO_INSOMNIS_VERSION, true);
    }
}
