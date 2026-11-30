<?php

/*
 * Draco Insomnis for Laravel. Ab insomni custodita dracone.
 * Every part starts off: switch them on here or in .env.
 */

return [

    // The sign-up shield. Put the 'draco.signup' middleware on your registration route and
    // @dracoFields inside its form.
    'shield' => (bool) env('DRACO_SHIELD', false),

    // Firewall: 'off', 'log' (record what it would stop) or 'block'. Start with 'log'.
    // Emergency exit: DRACO_WAF_OFF=true in .env.
    'waf_mode' => env('DRACO_WAF_MODE', 'off'),
    'waf_off' => (bool) env('DRACO_WAF_OFF', false),

    // Anti-copy pace limit: 'off', 'log' or 'block'. Logged-in users are never limited.
    'pace_mode' => env('DRACO_PACE_MODE', 'off'),
    'anticopy_rate_ip' => (int) env('DRACO_RATE_IP', 120),
    'anticopy_rate_net' => (int) env('DRACO_RATE_NET', 600),

    // Where the visitor address comes from: '' (the connection, recommended), 'cf' (Cloudflare) or
    // 'xff' (X-Forwarded-For). Only change it when the app is behind that proxy.
    'proxy_header' => env('DRACO_PROXY_HEADER', ''),

    // The proxies allowed to set that header (addresses or CIDR, comma-separated). Empty: this machine
    // and private networks. Cloudflare's ranges are already known. A header from any other connection
    // is ignored, so nobody can pose as another address.
    'trusted_proxies' => env('DRACO_TRUSTED_PROXIES', ''),

    // Extra rented-server networks (CIDR, one per line), added to the ones Draco knows.
    'hosting_nets' => env('DRACO_HOSTING_NETS', ''),

    // Country filter (off by default): 'off', 'block' (refuse the countries listed) or 'allow' (only
    // those), for 'sensitive' (login, sign-up, anything posted) or the whole 'site', and 'log' first.
    // The list (DB-IP Lite, CC BY 4.0) is downloaded by draco:cleanup and looked up locally.
    'geo_mode' => env('DRACO_GEO_MODE', 'off'),
    'geo_countries' => env('DRACO_GEO_COUNTRIES', ''),
    'geo_scope' => env('DRACO_GEO_SCOPE', 'sensitive'),
    'geo_action' => env('DRACO_GEO_ACTION', 'log'),
    'geo_file' => env('DRACO_GEO_FILE', ''),

    // Uploaded files through ClamAV before the app sees them: 'off', 'log' or 'block'. Needs clamd on
    // the server or in another container (Draco never installs it). DRACO_CLAM_SOCKET: '' finds it
    // (/var/run/clamav/clamd.ctl, 127.0.0.1:3310…), or a path or tcp://host:port. Every upload is checked,
    // also those of users with the bypass ability. If clamd does not answer, uploads go through.
    'clam_mode' => env('DRACO_CLAM_MODE', 'off'),
    'clam_socket' => env('DRACO_CLAM_SOCKET', ''),

    // Security headers on answers (nosniff, SAMEORIGIN, Referrer-Policy, Permissions-Policy), and HSTS
    // over HTTPS for 6 months. Both off by default; never one the app already set.
    'headers' => (bool) env('DRACO_HEADERS', false),
    'hsts' => (bool) env('DRACO_HSTS', false),

    // Password rules (off by default), through new \DracoInsomnis\Laravel\Rules\DracoPassword() or
    // 'draco_password' in your validation: a minimum length (8 to 64; 0 = none) and refusing passwords
    // found in known data breaches, asked to Have I Been Pwned with k-anonymity (only 5 characters of
    // the SHA-1 leave the server; if it does not answer in 3 s, the password is accepted).
    'pwd_min' => (int) env('DRACO_PWD_MIN', 0),
    'pwd_breached' => (bool) env('DRACO_PWD_BREACHED', false),

    // A Gate ability: users who pass it are never inspected by the firewall, and the addresses they
    // work from are never blocked or limited. null = nobody is exempt by role.
    'bypass_ability' => env('DRACO_BYPASS_ABILITY'),

    // Who gets the e-mail when a visitor asks to review a block (at most one an hour). Empty: the
    // MAIL_FROM_ADDRESS. The queue itself is in php artisan draco:reviews.
    'notify' => env('DRACO_NOTIFY', ''),

    // Addresses that are never blocked or limited (comma-separated), on top of the remembered ones.
    'admin_ips' => array_filter(array_map('trim', explode(',', (string) env('DRACO_ADMIN_IPS', '')))),

    // Paths that are never inspected or limited (start of the path), such as health checks or webhooks
    // that receive signed payloads.
    'except' => ['up'],

    // Middleware groups that get the check for requests with a session (the global middleware
    // already checks the ones without).
    'groups' => ['web', 'api'],

    // Form fields read by 'draco.signup'.
    'signup_fields' => [
        'username' => 'name',
        'email' => 'email',
    ],

    // Cache store for counters (null = the default store). Redis or database are best with several
    // servers.
    'cache_store' => env('DRACO_CACHE_STORE'),

    // Database connection for the evidence and the block list (null = the default connection).
    'connection' => env('DRACO_DB_CONNECTION'),

    // Passkeys (docs/adr/0009), off by default. Draco gives the routes, two tables, a script
    // (@dracoPasskeys) and the 'draco.passkey' middleware; your login and settings pages put the
    // buttons where they belong (see the README). The app must be served over HTTPS (or localhost).
    'passkeys' => [
        'enabled' => (bool) env('DRACO_PASSKEYS', false),
        // The host name passkeys are bound to, and the addresses the pages are served from.
        // Empty: the host of APP_URL, and APP_URL itself.
        'rp_id' => env('DRACO_PASSKEY_RP_ID', ''),
        'origins' => array_filter(array_map('trim', explode(',', (string) env('DRACO_PASSKEY_ORIGINS', '')))),
        // The name the browser shows when a passkey is added. Empty: APP_NAME.
        'rp_name' => env('DRACO_PASSKEY_RP_NAME', ''),
        // Logging in without a password (the passkey must check the person: fingerprint, face or PIN).
        'login' => (bool) env('DRACO_PASSKEY_LOGIN', true),
        // Whether the authenticator must check the person when a passkey is added or confirmed:
        // 'preferred' or 'required'. Logging in without a password always requires it.
        'user_verification' => env('DRACO_PASSKEY_UV', 'preferred'),
        // Where the routes live and what they run with.
        'prefix' => 'draco/passkeys',
        'middleware' => ['web'],
        // The auth guard to log in with (null = the default guard).
        'guard' => null,
        // After logging in or confirming, when there is no intended URL.
        'redirect' => '/',
        // Where the 'draco.passkey' middleware sends people who have a passkey, once per session.
        // null = Draco's own small page at {prefix}/confirm.
        'confirm_url' => null,
        'max' => 10,
    ],
];
