#!/usr/bin/env bash
# Real HTTP requests against the throwaway site made by bin/ci-wp-setup.sh, served at WP_URL.
# Covers what ends a request (403 pages, redirects, the confirmation page, the login code) and so
# cannot run inside PHPUnit.
set -uo pipefail
cd "$(dirname "$0")/.."
WP_DIR=${WP_DIR:-/tmp/wordpress}
BASE=${WP_URL:-http://127.0.0.1:8080}
UA='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36'
[ -e "$WP_DIR/.draco-ci" ] || { echo "$WP_DIR is not a test site" >&2; exit 1; }
wp() { command wp --path="$WP_DIR" --allow-root "$@"; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fails=0
pass() { echo "ok   - $1"; }
fail() { echo "FAIL - $1"; fails=$((fails + 1)); }
expect() { # name expected actual
  if [ "$2" = "$3" ]; then pass "$1"; else fail "$1 (expected '$2', got '$3')"; fi
}
contains() { # name needle file
  if grep -q -- "$2" "$3"; then pass "$1"; else fail "$1 (no '$2')"; fi
}
code() { curl -s -A "$UA" -o "$tmp/body" -w '%{http_code}' "$@"; }
# The value of the form field called $1 in the last page, whatever the order of its attributes
# (WordPress 7.2's wp_kses rewrites tags and sorts their attributes).
field() { grep -o "<input[^>]*name=\"$1\"[^>]*>" "$tmp/body" | head -1 | sed -n 's/.*value="\([^"]*\)".*/\1/p'; }
prefix=$(wp db prefix)
reset() {
  wp db query "TRUNCATE ${prefix}draco_events; TRUNCATE ${prefix}draco_blocks;" >/dev/null 2>&1 || true
  wp transient delete --all >/dev/null
  for o in draco_waf_enabled draco_waf_mode draco_mfa_enabled draco_shield_enabled draco_anticopy_rest draco_anticopy_rest_allow draco_anticopy_rate draco_anticopy_rate_ip; do wp option delete "$o" >/dev/null 2>&1; done
  : > "$WP_DIR/wp-content/ci-mail.jsonl"
}

echo "# site"
reset
expect "home page answers" 200 "$(code "$BASE/")"

echo "# firewall, blocking mode"
wp option update draco_waf_enabled yes >/dev/null
wp option update draco_waf_mode block >/dev/null
expect "SQL injection gets 403" 403 "$(code "$BASE/?q=1%27%20UNION%20SELECT%20user_pass%20FROM%20wp_users--%20")"
contains "403 page says why" "Request blocked" "$tmp/body"
expect "ordinary search still works" 200 "$(code "$BASE/?s=european+union+select+committee")"
expect ".env probe gets 403" 403 "$(code "$BASE/.env")"
multicall='<?xml version="1.0"?><methodCall><methodName>system.multicall</methodName><params><param><value><array><data></data></array></value></param></params></methodCall>'
expect "XML-RPC system.multicall gets 403" 403 "$(code -X POST -H 'Content-Type: text/xml' --data "$multicall" "$BASE/xmlrpc.php")"
expect "author scan is redirected" 301 "$(code "$BASE/?author=1")"
expect "user list hidden from visitors" 404 "$(code "$BASE/?rest_route=/wp/v2/users")"
expect "attacks are logged" 3 "$(wp db query "SELECT COUNT(*) FROM ${prefix}draco_events WHERE endpoint LIKE 'waf:%'" --skip-column-names)"
reset

echo "# confirmation link"
token=$(wp eval 'DracoInsomnis\Gate\Store::ensureTable(); echo DracoInsomnis\Gate\Store::create("form", "cf7", "ana@example.org", "127.0.0.1")["token"];')
link="$BASE/wp-admin/admin-ajax.php?action=draco_verify&t=$token"
expect "opening the link answers" 200 "$(code "$link")"
contains "opening the link only shows a button" 'type="submit"' "$tmp/body"
expect "opening the link confirms nothing (mail scanners open links)" pending \
  "$(wp db query "SELECT status FROM ${prefix}draco_submissions ORDER BY id DESC LIMIT 1" --skip-column-names)"
code -X POST --data "action=draco_verify&t=$token" "$BASE/wp-admin/admin-ajax.php" >/dev/null
contains "pressing the button sends it" "has been sent" "$tmp/body"
code -X POST --data "action=draco_verify&t=$token" "$BASE/wp-admin/admin-ajax.php" >/dev/null
contains "a link works once" "already used" "$tmp/body"
reset

echo "# anti-bot shield on the WordPress sign-up form"
wp option update users_can_register 1 >/dev/null
wp option update draco_shield_enabled yes >/dev/null
trap_field=$(wp eval 'echo DracoInsomnis\Shield\Guard::trapField();')
code -X POST --data "user_login=usru88w16kx&user_email=bot@spam.example&$trap_field=http://spam.example&wp-submit=Register" \
  "$BASE/wp-login.php?action=register" >/dev/null
contains "a bot is turned away" "could not be completed" "$tmp/body"
expect "no account for the bot" "" "$(wp user get bot@spam.example --field=ID 2>/dev/null)"
code -c "$tmp/jar" "$BASE/wp-login.php?action=register" >/dev/null
stamp_field=$(wp eval 'echo DracoInsomnis\Shield\Guard::stampField();')
stamp=$(field "$stamp_field")
[ -n "$stamp" ] && pass "the form carries the page stamp" || fail "the form carries the page stamp"
sleep 4
code -b "$tmp/jar" -X POST --data "user_login=maria1985&user_email=maria1985@example.org&$stamp_field=$stamp&$trap_field=&wp-submit=Register" \
  "$BASE/wp-login.php?action=register" >/dev/null
person=$(wp user get maria1985 --field=ID 2>/dev/null || true)
[ -n "$person" ] && pass "a person signs up" || fail "a person signs up"
[ -n "$person" ] && wp user delete "$person" --yes >/dev/null
wp option update users_can_register 0 >/dev/null
reset

echo "# anti-copy"
wp option update draco_anticopy_rest block >/dev/null
expect "content API closed to anonymous visitors" 401 "$(code "$BASE/?rest_route=/wp/v2/posts")"
expect "a program calling itself Googlebot is not let in" 401 "$(code -A 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)' "$BASE/?rest_route=/wp/v2/posts")"
expect "the API index stays open" 200 "$(code "$BASE/?rest_route=/")"
wp option update draco_anticopy_rest_allow /wp/v2/posts >/dev/null
expect "a route on the allow list opens" 200 "$(code "$BASE/?rest_route=/wp/v2/posts")"
wp option update draco_anticopy_rest off >/dev/null
wp option update draco_anticopy_rate block >/dev/null
wp option update draco_anticopy_rate_ip 10 >/dev/null
codes=""
for i in $(seq 1 25); do codes="$codes $(curl -s -A "$UA" -o /dev/null -D "$tmp/head$i" -w '%{http_code}' "$BASE/?s=page$i")"; done
case "$codes" in *429*) pass "too many pages in a minute get 429";; *) fail "too many pages in a minute get 429 (got$codes)";; esac
if grep -qil '^retry-after:' "$tmp"/head*; then pass "the 429 says when to come back"; else fail "the 429 says when to come back"; fi
case "$codes" in *200*) pass "the first pages were served";; *) fail "the first pages were served";; esac
reset

echo "# login code by e-mail"
wp option update draco_mfa_enabled yes >/dev/null
login() { # password
  curl -s -A "$UA" -c "$tmp/jar" -b "$tmp/jar" -b 'wordpress_test_cookie=WP%20Cookie%20check' -o "$tmp/body" -D "$tmp/head" \
    --data-urlencode "log=admin" --data-urlencode "pwd=$1" --data "testcookie=1&wp-submit=Log+In" "$BASE/wp-login.php"
}
rm -f "$tmp/jar"
login wrong-password
expect "a wrong password earns no code" 0 "$(grep -c . "$WP_DIR/wp-content/ci-mail.jsonl")"
login Admin-Pass-CI-1
contains "the right password leads to the code step" "action=draco_mfa" "$tmp/head"
if grep -qi '^set-cookie: wordpress_logged_in' "$tmp/head"; then fail "no session before the code"; else pass "no session before the code"; fi
mfa_code=$(php -r '$l = file($argv[1]); $m = json_decode(end($l), true); preg_match("/(?<!\d)(\d{6})(?!\d)/", strip_tags($m["message"]), $x); echo $x[1] ?? "";' "$WP_DIR/wp-content/ci-mail.jsonl")
[ -n "$mfa_code" ] && pass "the code arrives by e-mail" || fail "the code arrives by e-mail"
curl -s -A "$UA" -c "$tmp/jar" -b "$tmp/jar" -o "$tmp/body" "$BASE/wp-login.php?action=draco_mfa"
nonce=$(field _wpnonce)
curl -s -A "$UA" -c "$tmp/jar" -b "$tmp/jar" -o "$tmp/body" -D "$tmp/head" \
  --data "code=000000&_wpnonce=$nonce" "$BASE/wp-login.php?action=draco_mfa"
contains "a wrong code is refused" "Wrong code" "$tmp/body"
curl -s -A "$UA" -c "$tmp/jar" -b "$tmp/jar" -o "$tmp/body" -D "$tmp/head" \
  --data "code=$mfa_code&_wpnonce=$nonce" "$BASE/wp-login.php?action=draco_mfa"
if grep -qi '^set-cookie: wordpress_logged_in' "$tmp/head"; then pass "the right code logs in"; else fail "the right code logs in"; fi
reset

echo "# login app and backup codes (docs/adr/0003)"
wp option update draco_mfa_enabled yes >/dev/null
admin_id=$(wp user get admin --field=ID)
# Switched on with the code of the step before, so the current one is still unused at login.
backup=$(wp eval '$s = DracoInsomnis\Login\AppFactor::begin('"$admin_id"'); $c = []; DracoInsomnis\Login\AppFactor::confirm('"$admin_id"', DracoInsomnis\Login\Totp::code((string) DracoInsomnis\Login\Totp::base32Decode($s), time() - 30), $c); echo $c[0] ?? "";')
[ -n "$backup" ] && pass "the app is switched on" || fail "the app is switched on"
app_code() { wp eval 'echo DracoInsomnis\Login\Totp::code((string) DracoInsomnis\Login\Totp::base32Decode(DracoInsomnis\Login\AppFactor::secret('"$admin_id"')), time());'; }
code_step() { # field=value
  curl -s -A "$UA" -c "$tmp/jar" -b "$tmp/jar" -o "$tmp/body" "$BASE/wp-login.php?action=draco_mfa"
  nonce=$(field _wpnonce)
  curl -s -A "$UA" -c "$tmp/jar" -b "$tmp/jar" -o "$tmp/body" -D "$tmp/head" --data "$1&_wpnonce=$nonce" "$BASE/wp-login.php?action=draco_mfa"
}
rm -f "$tmp/jar"
login Admin-Pass-CI-1
contains "with the app, the right password still leads to the code step" "action=draco_mfa" "$tmp/head"
expect "the app is asked first: no e-mail sent" 0 "$(grep -c . "$WP_DIR/wp-content/ci-mail.jsonl")"
curl -s -A "$UA" -c "$tmp/jar" -b "$tmp/jar" -o "$tmp/body" "$BASE/wp-login.php?action=draco_mfa"
contains "the screen asks for the app code" "Code from the app" "$tmp/body"
contains "a backup code can be used" 'name="backup"' "$tmp/body"
contains "e-mail stays one click away" 'name="use_email"' "$tmp/body"
code_step "code=000000"
contains "a wrong app code is refused" "Wrong code" "$tmp/body"
code_step "code=$(app_code)"
if grep -qi '^set-cookie: wordpress_logged_in' "$tmp/head"; then pass "the app code logs in"; else fail "the app code logs in"; fi
rm -f "$tmp/jar"
login Admin-Pass-CI-1
code_step "use_email=1"
expect "«by e-mail instead» sends a code" 1 "$(grep -c . "$WP_DIR/wp-content/ci-mail.jsonl")"
contains "and shows the e-mail step" "Use my login app instead" "$tmp/body"
: > "$WP_DIR/wp-content/ci-mail.jsonl"
rm -f "$tmp/jar"
login Admin-Pass-CI-1
code_step "backup=$backup"
if grep -qi '^set-cookie: wordpress_logged_in' "$tmp/head"; then pass "a backup code logs in"; else fail "a backup code logs in"; fi
contains "the person is told a backup code was used" "Backup codes left: 9" "$WP_DIR/wp-content/ci-mail.jsonl"
rm -f "$tmp/jar"
login Admin-Pass-CI-1
code_step "backup=$backup"
if grep -qi '^set-cookie: wordpress_logged_in' "$tmp/head"; then fail "a backup code works once"; else pass "a backup code works once"; fi
wp eval 'DracoInsomnis\Login\AppFactor::disable('"$admin_id"');'
reset

echo "# privileged accounts lock: every way in, not only wp-login.php"
wp config set WP_ENVIRONMENT_TYPE local >/dev/null # application passwords without HTTPS
wp eval 'DracoInsomnis\Login\AccountLock::enable(get_user_by("login", "admin"));' >/dev/null
wp user create intruder intruder@example.net --role=administrator --user_pass=Intruder-Pass-1 >/dev/null
admin_app=$(wp user application-password create admin ci --porcelain)
intruder_app=$(wp user application-password create intruder ci --porcelain)
expect "REST: the approved owner gets in" 200 "$(code -u "admin:$admin_app" "$BASE/?rest_route=/wp/v2/users/me")"
expect "REST: an administrator nobody approved does not" 401 "$(code -u "intruder:$intruder_app" "$BASE/?rest_route=/wp/v2/users/me")"
rpc() { curl -s -A "$UA" -H 'Content-Type: text/xml' --data "<?xml version=\"1.0\"?><methodCall><methodName>wp.getUsersBlogs</methodName><params><param><value>$1</value></param><param><value>$2</value></param></params></methodCall>" "$BASE/xmlrpc.php"; }
rpc intruder Intruder-Pass-1 > "$tmp/body"; contains "XML-RPC: the unapproved administrator is refused" "faultCode" "$tmp/body"
rpc admin Admin-Pass-CI-1 > "$tmp/body"; contains "XML-RPC: the owner works" "blogName" "$tmp/body"
code --data "log=intruder&pwd=Intruder-Pass-1&wp-submit=Log+In&testcookie=1" -b 'wordpress_test_cookie=WP+Cookie+check' "$BASE/wp-login.php" >/dev/null
contains "login form: told to wait for the owner" "approved by the site owner" "$tmp/body"
wp option update admin_email attacker@example.net >/dev/null # not the owner at the panel
expect "a changed site e-mail pauses even the owner" 401 "$(code -u "admin:$admin_app" "$BASE/?rest_route=/wp/v2/users/me")"
link=$(php -r 'foreach (file($argv[1]) as $l) { $m = json_decode($l, true); $to = is_array($m["to"]) ? implode(",", $m["to"]) : $m["to"]; if (str_contains($to, "admin@example.org") && preg_match("#https?://\S+action=draco_lock\S+#", $m["message"], $x)) { $u = $x[0]; } } echo $u ?? "";' "$WP_DIR/wp-content/ci-mail.jsonl")
[ -n "$link" ] && pass "the owner (old address) gets the confirmation link" || fail "the owner (old address) gets the confirmation link"
to_new=$(php -r '$n = 0; foreach (file($argv[1]) as $l) { $m = json_decode($l, true); $to = is_array($m["to"]) ? implode(",", $m["to"]) : $m["to"]; $n += str_contains($to, "attacker@example.net") && str_contains($m["message"], "draco_lock") ? 1 : 0; } echo $n;' "$WP_DIR/wp-content/ci-mail.jsonl")
expect "no confirmation link goes to the new address" 0 "$to_new"
link=${link//&amp;/&}
code "$link" >/dev/null
nonce=$(field _wpnonce)
expect "opening the link alone changes nothing" 401 "$(code -u "admin:$admin_app" "$BASE/?rest_route=/wp/v2/users/me")"
code --data "_wpnonce=$nonce" "$link" >/dev/null
contains "confirming unpauses" "Done" "$tmp/body"
expect "the owner is back" 200 "$(code -u "admin:$admin_app" "$BASE/?rest_route=/wp/v2/users/me")"
expect "the link works once" 410 "$(code "$link")"
wp eval 'DracoInsomnis\Login\AccountLock::disable();' >/dev/null
wp option update admin_email admin@example.org >/dev/null
wp user delete intruder --yes >/dev/null
wp user application-password delete admin --all >/dev/null 2>&1
wp config delete WP_ENVIRONMENT_TYPE >/dev/null
reset

echo "# hide versions: no PHP version in X-Powered-By (the server here runs with expose_php on)"
powered() { curl -s -A "$UA" -o /dev/null -D - "$1" | tr -d '\r' | grep -i '^x-powered-by:' | head -1; }
wp option delete draco_hide_versions >/dev/null 2>&1
if [ -n "$(powered "$BASE/?rest_route=/")" ]; then pass "switched off, PHP still says its version (the check below means something)"; else fail "the test server sends no X-Powered-By: start it with -d expose_php=1"; fi
wp option update draco_hide_versions yes >/dev/null
expect "REST API: no X-Powered-By" "" "$(powered "$BASE/?rest_route=/")"
expect "wp-login.php: no X-Powered-By" "" "$(powered "$BASE/wp-login.php")"
expect "admin-ajax.php: no X-Powered-By" "" "$(powered "$BASE/wp-admin/admin-ajax.php")"
# The home page last: `php -S` keeps a removed header removed for the next requests it serves.
expect "home page: no X-Powered-By" "" "$(powered "$BASE/")"
# The home page last: `php -S` keeps a removed header removed for the next requests it serves.
wp option delete draco_hide_versions >/dev/null

echo
if [ "$fails" -gt 0 ]; then echo "$fails check(s) failed"; exit 1; fi
echo "all HTTP checks passed"
