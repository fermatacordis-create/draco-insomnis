<?php
/**
 * Removing the plugin removes everything it stored: its tables and its options.
 */

declare(strict_types=1);

defined('WP_UNINSTALL_PLUGIN') || exit;

global $wpdb;
$wpdb->query('DROP TABLE IF EXISTS ' . $wpdb->prefix . 'draco_events'); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
$wpdb->query('DROP TABLE IF EXISTS ' . $wpdb->prefix . 'draco_blocks'); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
$wpdb->query('DROP TABLE IF EXISTS ' . $wpdb->prefix . 'draco_counters'); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
$wpdb->query('DROP TABLE IF EXISTS ' . $wpdb->prefix . 'draco_reviews'); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
$wpdb->query('DROP TABLE IF EXISTS ' . $wpdb->prefix . 'draco_submissions'); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
$wpdb->query('DROP TABLE IF EXISTS ' . $wpdb->prefix . 'draco_guardia_items'); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
$wpdb->query('DROP TABLE IF EXISTS ' . $wpdb->prefix . 'draco_guardia_observations'); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
$wpdb->query('DROP TABLE IF EXISTS ' . $wpdb->prefix . 'draco_changes'); // phpcs:ignore WordPress.DB.DirectDatabaseQuery

foreach (['draco_waf_enabled', 'draco_waf_mode', 'draco_waf_hide_users', 'draco_waf_xmlrpc_off', 'draco_waf_login_limit', 'draco_mfa_enabled','draco_mfa_who', 'draco_mfa_optional', 'draco_stepup', 'draco_stepup_minutes', 'draco_stepup_nopasskey', 'draco_strict','draco_mfa_trust', 'draco_passkey_login','draco_gate_schema','draco_gate_enabled', 'draco_gate_registration', 'draco_gate_comments', 'draco_mail_credit', 'draco_schema','draco_shield_enabled', 'draco_admin_ips', 'draco_secret', 'draco_hosting_nets', 'draco_proxy_header', 'draco_trusted_proxies', 'draco_geo_mode', 'draco_geo_countries', 'draco_geo_scope', 'draco_geo_action', 'draco_pwd_min', 'draco_pwd_breached', 'draco_headers', 'draco_hsts', 'draco_hide_versions', 'draco_securitytxt', 'draco_securitytxt_contact', 'draco_securitytxt_policy','draco_mail', 'draco_mail_log', 'draco_anticopy_rest', 'draco_anticopy_rest_allow', 'draco_anticopy_rate', 'draco_anticopy_rate_ip', 'draco_anticopy_rate_net', 'draco_urlhaus_enabled', 'draco_urlhaus_confirmed', 'draco_urlhaus_state', 'draco_phishtank_enabled', 'draco_phishtank_state', 'draco_tweetfeed_enabled', 'draco_tweetfeed_state', 'draco_guardia_schema', 'draco_guardia_last_scan', 'draco_guardia_reviewed', 'draco_guardia_core_checked', 'draco_guardia_plugins_checked', 'draco_guardia_db_checked', 'draco_guardia_cron_kept', 'draco_guardia_seal', 'draco_guardia_two_admins', 'draco_guardia_exposure_checked', 'draco_guardia_themes_checked', 'draco_guardia_theme_versions', 'draco_guardia_page_checked', 'draco_guardia_db_wide_checked', 'draco_guardia_themes_all_checked', 'draco_guardia_trusted_themes', 'draco_guardia_third_parties', 'draco_guardia_csp_report','draco_guardia_exposure_prev', 'draco_guardia_sps_history', 'draco_guardia_requests', 'draco_guardia_seal_lock', 'draco_guardia_alerts', 'draco_guardia_auto', 'draco_guardia_autoblock', 'draco_guardia_uploads_php', 'draco_guardia_uploads_status', 'draco_guardia_uploads_watch', 'draco_guardia_quarantine_dir', 'draco_guardia_job', 'draco_advisories_enabled', 'draco_advisories_cache', 'draco_advisories_result', 'draco_advisories_notified', 'draco_advisories_source', 'draco_advisories_index', 'draco_vpatch_enabled', 'draco_vpatch_list', 'draco_vpatch_modes', 'draco_headers_mic', 'draco_lock_enabled', 'draco_cosign_enabled', 'draco_cosign_remember', 'draco_defaults_version', 'draco_stamp_max_days', 'draco_early', 'draco_early_status', 'draco_bots_mode', 'draco_bot_lists', 'draco_pqc_history', 'draco_pqc_last', 'draco_pqc_alerted', 'draco_changes_schema', 'draco_changes_seal', 'draco_changes_lock', 'draco_changes_pruned', 'draco_guardia_origins', 'draco_guardia_checking'] as $draco_option) {
    delete_option($draco_option);
}
$wpdb->query("DELETE FROM {$wpdb->options} WHERE option_name LIKE '\\_transient\\_draco\\_%' OR option_name LIKE '\\_transient\\_timeout\\_draco\\_%'"); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
foreach (['_draco_trusted_devices', '_draco_cosign_devices', '_draco_recovery_email', '_draco_recovery_emails', '_draco_recovery_email_1', '_draco_recovery_email_2', '_draco_recovery_email_3', '_draco_recovery_pending', '_draco_recovery_force', '_draco_pending', '_draco_review', '_draco_pwd_breached', '_draco_app_secret', '_draco_app_pending', '_draco_app_last', '_draco_app_codes', '_draco_app_since', '_draco_passkeys', '_draco_passkey_handle', '_draco_passkey_only', '_draco_stepup_open', '_draco_stepup_code', '_draco_strict_request', '_draco_strict_open'] as $draco_meta) {
    delete_metadata('user', 0, $draco_meta, '', true);
}
// «_draco_revoked_roles» stays (docs/adr/0004): it is the only record of the roles an account had
// before Guardia removed them, and an administrator may still need it to give them back by hand.
wp_clear_scheduled_hook('draco_cleanup');
$draco_upload = wp_upload_dir(null, false);
wp_delete_file(trailingslashit((string) $draco_upload['basedir']) . 'draco-insomnis/draco-geo.bin');
foreach (['urlhaus', 'phishtank', 'tweetfeed'] as $draco_feed) {
    wp_delete_file(trailingslashit((string) $draco_upload['basedir']) . 'draco-insomnis/' . $draco_feed . '.idx');
}
wp_delete_file(trailingslashit((string) $draco_upload['basedir']) . 'draco-insomnis/wordfence-index.lines.gz');
foreach ((array) glob(trailingslashit((string) $draco_upload['basedir']) . 'draco-insomnis/core-*.json') as $draco_core) {
    wp_delete_file((string) $draco_core);
}
// Guardia's blocks (docs/adr/0002) leave the .htaccess with it. Its quarantine folder is not deleted:
// the files in it are evidence that belongs to the site's owner (its path was on the Integrity screen).
$draco_htaccess = ABSPATH . '.htaccess';
if (is_file($draco_htaccess) && is_writable($draco_htaccess)) { // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable
    $draco_rules = (string) file_get_contents($draco_htaccess);
    $draco_clean = (string) preg_replace('/^# BEGIN Draco Guardia\R.*?^# END Draco Guardia\R?/ms', '', $draco_rules);
    if ($draco_clean !== $draco_rules) {
        file_put_contents($draco_htaccess, ltrim($draco_clean, "\r\n"), LOCK_EX); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents, PluginCheck.CodeAnalysis.WriteFile.ABSPATHDetected -- removes Draco's own section from the site's .htaccess
    }
}
// The media folder's section (no PHP from the web) leaves with it; what plugins wrote there stays.
$draco_up_htaccess = trailingslashit((string) $draco_upload['basedir']) . '.htaccess';
if (is_file($draco_up_htaccess) && is_writable($draco_up_htaccess)) { // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable
    $draco_up_rules = (string) file_get_contents($draco_up_htaccess);
    $draco_up_clean = ltrim((string) preg_replace('/^# BEGIN Draco Uploads\R.*?^# END Draco Uploads\R?(?:\R(?=\S))?/ms', '', $draco_up_rules), "\r\n");
    if ($draco_up_clean !== $draco_up_rules) {
        if ($draco_up_clean === '') {
            wp_delete_file($draco_up_htaccess);
        } else {
            file_put_contents($draco_up_htaccess, $draco_up_clean, LOCK_EX); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- removes Draco's own section from the media folder's .htaccess
        }
    }
}
// Early protection: deactivation already took Draco's line out of .htaccess / .user.ini. Its files go too.
// The stub in the site's root only when the line was in .htaccess (read again on every request) and PHP no
// longer loads it. Never after .user.ini, and never when the kind is unknown: PHP-FPM may read the old
// .user.ini for some minutes more, and a missing prepend file stops every request with a fatal error (seen
// in the PHP-FPM lab when Draco was deactivated and uninstalled at once). The stub left behind does nothing
// without Draco.
$draco_early_status = get_option('draco_early_status', []);
$draco_early_stub = ABSPATH . 'draco-insomnis-early.php';
if (is_file($draco_early_stub) && (is_array($draco_early_status) ? ($draco_early_status['kind'] ?? '') : '') === 'htaccess'
    && realpath((string) ini_get('auto_prepend_file')) !== realpath($draco_early_stub)) {
    wp_delete_file($draco_early_stub);
}
foreach (['early-config.php', 'early-events.log'] as $draco_early_file) {
    wp_delete_file(trailingslashit((string) $draco_upload['basedir']) . 'draco-insomnis/' . $draco_early_file);
}
foreach ((array) glob(trailingslashit((string) $draco_upload['basedir']) . 'draco-insomnis/fake-bots-*.cnt') as $draco_bots_file) {
    wp_delete_file((string) $draco_bots_file);
}
delete_option('draco_early_status');
wp_clear_scheduled_hook('draco_bot_lists_refresh');
wp_clear_scheduled_hook('draco_early_verify');
wp_clear_scheduled_hook('draco_guardia_uploads_rule');
wp_clear_scheduled_hook('draco_guardia_uploads_watch');
wp_clear_scheduled_hook('draco_urlhaus_update');
wp_clear_scheduled_hook('draco_gate_cleanup');
wp_clear_scheduled_hook('draco_guardia_scan');
wp_clear_scheduled_hook('draco_guardia_step');
wp_clear_scheduled_hook('draco_advisories_check');
wp_clear_scheduled_hook('draco_pqc_check');
wp_clear_scheduled_hook('draco_changes_finish');
