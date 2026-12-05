#!/usr/bin/env bash
# End-to-end test of the PrestaShop module against a real shop (CI or a lab). Requests come from this
# machine, so any automatic block only hits its own address.
#   BASE=http://127.0.0.1 MYSQL="mysql -h127.0.0.1 -uroot -proot prestashop" tests/e2e/prestashop.sh
# Without MYSQL, run it in the shop root: the database is read through app/config/parameters.php.
set -uo pipefail
: "${BASE:?BASE is required}"
PHP="${PHP:-php}"
REG="${REGISTER_URL:-$BASE/index.php?controller=registration}"
UA='Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36'
pass=0; fail=0
ok() { echo "  OK   $1"; pass=$((pass+1)); }
ko() { echo "  FAIL $1"; fail=$((fail+1)); }

sql() {
  if [ -n "${MYSQL:-}" ]; then $MYSQL -N -B -e "$1" 2>/dev/null | tr '\t' '|'; return; fi
  $PHP -r '
    $p = (require "app/config/parameters.php")["parameters"];
    $db = new PDO("mysql:host=".$p["database_host"].";dbname=".$p["database_name"].";charset=utf8mb4", $p["database_user"], $p["database_password"]);
    $st = $db->query($argv[1]);
    if ($st && $st->columnCount()) { foreach ($st->fetchAll(PDO::FETCH_NUM) as $r) echo implode("|", $r), "\n"; }
  ' "$1"
}
setcfg() { sql "UPDATE ps_configuration SET value='$2', date_upd=NOW() WHERE name='$1'"; [ "$(sql "SELECT COUNT(*) FROM ps_configuration WHERE name='$1'")" = 1 ] || sql "INSERT INTO ps_configuration (name, value, date_add, date_upd) VALUES ('$1', '$2', NOW(), NOW())"; }
reset() { sql "DELETE FROM ps_draco_events"; sql "DELETE FROM ps_draco_blocks"; sql "DELETE FROM ps_draco_cache"; }
code() { curl -s -o /dev/null -w '%{http_code}' -A "$UA" "$@"; }

echo "== tables"
[ "$(sql "SHOW TABLES LIKE 'ps_draco_%'" | wc -l)" = 3 ] && ok "3 tables created" || ko "tables"
[ "$(sql "SELECT LENGTH(value) FROM ps_configuration WHERE name='DRACO_SECRET'")" = 64 ] && ok "per-shop secret" || ko "secret"
reset

echo "== everything off: the shop works as before"
setcfg DRACO_SHIELD 0; setcfg DRACO_WAF_MODE off; setcfg DRACO_PACE_MODE off
c=$(code "$BASE/"); [ "$c" = 200 ] && ok "home 200" || ko "home $c"
c=$(code "$BASE/?q=1%27%20union%20select%20passwd%20from%20ps_employee--%20"); [ "$c" = 200 ] && ok "attack passes while off ($c)" || ko "off attack $c"

echo "== firewall: log only"
setcfg DRACO_WAF_MODE log
c=$(code "$BASE/?q=1%27%20union%20select%20passwd%20from%20ps_employee--%20"); [ "$c" = 200 ] && ok "log only lets it through" || ko "log $c"
r=$(sql "SELECT endpoint, verdict FROM ps_draco_events ORDER BY id_event DESC LIMIT 1"); [ "$r" = "waf:sqli|doubtful" ] && ok "logged as $r" || ko "log row: $r"
c=$(code "$BASE/?q=union+select+committee"); [ "$c" = 200 ] && ok "ordinary words pass" || ko "words $c"

echo "== firewall: block"
setcfg DRACO_WAF_MODE block
out=$(curl -s -w '\n%{http_code}' -A "$UA" "$BASE/?q=1%27%20union%20select%20passwd%20from%20ps_employee--%20")
[ "$(echo "$out" | tail -1)" = 403 ] && ok "attack gets 403" || ko "block $(echo "$out" | tail -1)"
echo "$out" | grep -q 'Ref\.' && ok "403 page without details" || ko "403 page"
c=$(curl -s -o /dev/null -w '%{http_code}' -A 'sqlmap/1.8' "$BASE/"); [ "$c" = 403 ] && ok "scanner gets 403" || ko "scanner $c"
c=$(code "$BASE/.env"); [ "$c" != 200 ] && ok ".env probe not served ($c)" || ko ".env $c"
for i in 1 2 3 4 5; do code "$BASE/?q=1%27%20union%20select%20passwd%20from%20ps_employee--%20" >/dev/null; done
[ "$(sql "SELECT COUNT(*) FROM ps_draco_blocks WHERE kind='ip'")" -ge 1 ] && ok "5 attacks block the address: $(sql "SELECT reason FROM ps_draco_blocks LIMIT 1")" || ko "auto block"
c=$(code "$BASE/"); [ "$c" = 200 ] && ok "blocked address can still browse" || ko "browse $c"
c=$(code -X POST -d 'x=1' "$BASE/"); [ "$c" = 403 ] && ok "blocked address cannot post" || ko "post $c"
setcfg DRACO_WAF_MODE off
reset

echo "== shield on sign-up"
setcfg DRACO_SHIELD 1
jar=$(mktemp)
page=$(curl -sL -c "$jar" -b "$jar" -A "$UA" "$REG")
stampf=$(echo "$page" | grep -o 'name="dr_[a-f0-9]\{8\}" value="[0-9]*\.[a-f0-9]*"' | head -1)
trapf=$(echo "$page" | grep -o 'name="[a-z_]*_[a-f0-9]\{4\}" value="" tabindex="-1"' | head -1 | sed 's/name="\([^"]*\)".*/\1/')
[ -n "$stampf" ] && ok "form has the page stamp" || ko "no stamp in form"
[ -n "$trapf" ] && ok "form has the trap field ($trapf)" || ko "no trap in form"
sname=$(echo "$stampf" | sed 's/name="\([^"]*\)".*/\1/'); sval=$(echo "$stampf" | sed 's/.*value="\([^"]*\)"/\1/')
fields=$(echo "$page" | grep -o 'name="\(psgdpr\|customer_privacy\|id_gender\)"' | sort -u | tr '\n' ' ')
echo "     extra fields in this form: $fields"
common=(-d submitCreate=1 -d id_gender=1 -d password=Draco-Lab-2026! -d psgdpr=1 -d customer_privacy=1)

before=$(sql "SELECT COUNT(*) FROM ps_customer")
curl -s -o /dev/null -c "$jar" -b "$jar" -A "$UA" "${common[@]}" -d firstname=Usru -d lastname=Qmqzydgrkv -d email="bot$RANDOM@spam.example" -d "$trapf=http://spam.example" "$REG"
[ "$(sql "SELECT COUNT(*) FROM ps_customer")" = "$before" ] && ok "bot gets no account" || ko "bot account created"
r=$(sql "SELECT endpoint, verdict, reasons FROM ps_draco_events ORDER BY id_event DESC LIMIT 1"); [[ "$r" == ps_register\|bot\|*honeypot* ]] && ok "kept as evidence: $r" || ko "evidence: $r"

curl -s -o /dev/null -A 'python-requests/2.32' "${common[@]}" -d firstname=Verifrw8 -d lastname=Mfsrh -d email="script$RANDOM@spam.example" "$REG"
[ "$(sql "SELECT COUNT(*) FROM ps_customer")" = "$before" ] && ok "script posting straight to the form gets no account" || ko "script account created"

sleep 4
email="maria.lab$RANDOM@example.org"
curl -s -o /dev/null -c "$jar" -b "$jar" -A "$UA" "${common[@]}" -d firstname=Maria -d lastname=Garcia -d email="$email" -d "$sname=$sval" "$REG"
[ "$(sql "SELECT COUNT(*) FROM ps_customer WHERE email='$email'")" = 1 ] && ok "person signs up normally" || ko "person could not sign up"
for id in $(sql "SELECT id_customer FROM ps_customer WHERE email LIKE 'maria.lab%@example.org' OR email LIKE '%@spam.example'"); do sql "DELETE FROM ps_customer_group WHERE id_customer=$id"; sql "DELETE FROM ps_customer WHERE id_customer=$id"; done; echo "     test accounts removed"
setcfg DRACO_SHIELD 0
rm -f "$jar"
reset

# Files the shop reads: in CI the shop runs in a container (DOCKER_SHOP), in a lab it is this folder.
SHOPDIR=$([ -n "${DOCKER_SHOP:-}" ] && echo /var/www/html || pwd)
put_file() { if [ -n "${DOCKER_SHOP:-}" ]; then docker exec "$DOCKER_SHOP" mkdir -p "$(dirname "$2")"; docker cp "$1" "$DOCKER_SHOP:$2"; docker exec "$DOCKER_SHOP" chmod 644 "$2"; else mkdir -p "$(dirname "$2")"; cp "$1" "$2"; fi; }
del_file() { if [ -n "${DOCKER_SHOP:-}" ]; then docker exec "$DOCKER_SHOP" rm -f "$1"; else rm -f "$1"; fi; }
ATTACK="$BASE/?q=1%27%20union%20select%20passwd%20from%20ps_employee--%20"

echo "== security headers"
setcfg DRACO_PACE_MODE off
setcfg DRACO_HEADERS 1
h=$(curl -s -D - -o /dev/null -A "$UA" "$BASE/" | tr -d '\r')
echo "$h" | grep -qi '^x-content-type-options: nosniff' && ok "security headers sent when on" || ko "no security headers"
setcfg DRACO_HEADERS 0
h=$(curl -s -D - -o /dev/null -A "$UA" "$BASE/" | tr -d '\r')
echo "$h" | grep -qi '^permissions-policy:' && ko "headers still sent when off" || ok "no headers when off"

echo "== range blocked forever"
setcfg DRACO_WAF_MODE log
code "$ATTACK" >/dev/null
me=$(sql "SELECT ip FROM ps_draco_events ORDER BY id_event DESC LIMIT 1")
net=$($PHP -r '$b = inet_pton($argv[1]); $v6 = strlen($b) === 16; $keep = $v6 ? 6 : 3; $b = substr($b, 0, $keep) . str_repeat("\0", strlen($b) - $keep); echo inet_ntop($b), $v6 ? "/48" : "/24";' "$me")
sql "INSERT INTO ps_draco_blocks (kind, value, reason, created_at, until_at) VALUES ('net', '$net', 'e2e range', UTC_TIMESTAMP(), '9999-12-31 23:59:59')"
c=$(code "$BASE/"); [ "$c" = 200 ] && ok "an address in the range $net can still browse" || ko "range read $c"
c=$(code -X POST -d 'x=1' "$BASE/"); [ "$c" = 403 ] && ok "an address in the range cannot post" || ko "range post $c"
reset

echo "== country filter"
geo="$SHOPDIR/var/dracoinsomnis/draco-geo.bin"
tmpgeo=$(mktemp)
$PHP -r '$ip = inet_pton($argv[2]); $v6 = strlen($ip) === 16; $n = $v6 ? 16 : 4; $zero = str_repeat("\0", $n); $next = $ip; for ($i = $n - 1; $i >= 0; $i--) { $c = ord($next[$i]); if ($c < 255) { $next[$i] = chr($c + 1); break; } $next[$i] = "\0"; } $rows = [[$zero, "--"], [$ip, "CN"], [$next, "--"]]; $bin = "DRGEO1" . gmdate("Ymd") . pack("NN", $v6 ? 0 : 3, $v6 ? 3 : 0); foreach ($rows as [$a, $c]) { $bin .= $a . $c; } file_put_contents($argv[1], $bin);' "$tmpgeo" "$me"
put_file "$tmpgeo" "$geo"; rm -f "$tmpgeo"
setcfg DRACO_WAF_MODE log; setcfg DRACO_GEO_COUNTRIES CN; setcfg DRACO_GEO_ACTION block; setcfg DRACO_GEO_MODE block
c=$(code "$BASE/"); [ "$c" = 200 ] && ok "country filter leaves browsing alone" || ko "geo read $c"
c=$(code "$BASE/index.php?controller=authentication"); [ "$c" = 403 ] && ok "a listed country cannot open the login page" || ko "geo login $c"
[ "$(sql "SELECT COUNT(*) FROM ps_draco_events WHERE endpoint='waf:geo'")" -ge 1 ] && ok "kept as evidence (waf:geo)" || ko "geo evidence"
[ "$(sql "SELECT COUNT(*) FROM ps_draco_blocks")" = 0 ] && ok "a country never blocks the address" || ko "geo blocked the address"
setcfg DRACO_GEO_MODE allow
c=$(code -L "$BASE/index.php?controller=authentication"); [ "$c" = 200 ] && ok "only-listed mode lets the listed country in" || ko "geo allow $c"
setcfg DRACO_GEO_MODE off; setcfg DRACO_GEO_COUNTRIES ''; setcfg DRACO_GEO_ACTION log; setcfg DRACO_WAF_MODE off
del_file "$geo"
reset

echo "== review request from the block page"
val() { echo "$1" | grep -o "name=\"$2\" value=\"[^\"]*\"" | head -1 | sed 's/.*value="\([^"]*\)"/\1/'; }
ATTACK="$BASE/?q=1%27%20union%20select%20passwd%20from%20ps_employee--%20"
setcfg DRACO_PACE_MODE off
setcfg DRACO_WAF_MODE block
page=$(curl -s -A "$UA" "$ATTACK&r=$RANDOM")
echo "$page" | grep -q 'name="draco_review"' && ok "the block page has the review form" || ko "no review form"
rts=$(val "$page" draco_ts); rsig=$(val "$page" draco_sig); rrule=$(val "$page" draco_rule)
c=$(curl -s -o /dev/null -w '%{http_code}' -A "$UA" -d draco_review=1 -d "draco_rule=$rrule" -d "draco_ts=$rts" -d "draco_sig=$rsig" -d draco_email=ana@example.org -d 'draco_message=I was searching' "$BASE/")
[ "$c" = 200 ] && ok "review request answered ($c)" || ko "review request $c"
[ "$(sql "SELECT COUNT(*) FROM ps_draco_events WHERE endpoint='review' AND verdict='pending'")" = 1 ] && ok "kept as a pending review" || ko "review not kept"
curl -s -o /dev/null -A "$UA" -d draco_review=1 -d "draco_rule=$rrule" -d "draco_ts=$rts" -d draco_sig=forged -d draco_email=bot@spam.example -d 'draco_message=spam' "$BASE/"
[ "$(sql "SELECT COUNT(*) FROM ps_draco_events WHERE endpoint='review'")" = 1 ] && ok "a forged review is dropped" || ko "forged review kept"
me=$(sql "SELECT ip FROM ps_draco_events WHERE endpoint='review' LIMIT 1")
sql "INSERT INTO ps_draco_blocks (kind, value, reason, created_at, until_at) VALUES ('allow', '$me', 'e2e', UTC_TIMESTAMP(), UTC_TIMESTAMP() + INTERVAL 1 DAY)"
c=$(code "$ATTACK&r=$RANDOM"); [ "$c" = 200 ] && ok "an address let through is not inspected" || ko "allowed address still blocked ($c)"
sql "DELETE FROM ps_draco_blocks WHERE kind='allow'"

echo "== firewall test button"
secret=$(sql "SELECT value FROM ps_configuration WHERE name='DRACO_SECRET'")
tok=$($PHP -r '$ts = time(); echo $ts, ".", hash_hmac("sha256", "waf-test|" . $ts, $argv[1]);' "$secret")
before=$(sql "SELECT COUNT(*) FROM ps_draco_events")
h=$(curl -s -D - -o /dev/null -A "$UA" -H "X-Draco-Test: $tok" "$BASE/" | tr -d '\r')
echo "$h" | grep -qi '^x-draco-test-result: sqli|block' && ok "signed test answered: blocked" || ko "test answer: $(echo "$h" | grep -i 'draco-test' | head -1)"
h=$(curl -s -D - -o /dev/null -A "$UA" -H "X-Draco-Test: 1.forged" "$BASE/" | tr -d '\r')
echo "$h" | grep -qi '^x-draco-test-result:' && ko "a forged test header was answered" || ok "a forged test header is ignored"
[ "$(sql "SELECT COUNT(*) FROM ps_draco_events")" = "$before" ] && ok "a test is never logged" || ko "test logged"
setcfg DRACO_WAF_MODE off
reset

echo "== site mail"
FIX="$(cd "$(dirname "$0")/.." && pwd)/fixtures/fake-smtp.php"
psphp() { if [ -n "${DOCKER_SHOP:-}" ]; then docker exec -u www-data -w /var/www/html "$DOCKER_SHOP" php -r "$1"; else $PHP -r "$1"; fi; }
BOOT='require "config/config.inc.php"; Module::getInstanceByName("dracoinsomnis");'
H='\DracoInsomnis\Presta\PsHost'
method=$(sql "SELECT value FROM ps_configuration WHERE name='PS_MAIL_METHOD'")
setcfg PS_MAIL_METHOD 1
v=$(psphp "$BOOT echo $H::mailVerdict();" 2>&1); [ "$v" = local ] && ok "PHP mail() is called out" || ko "verdict for mail(): [$v]"
setcfg PS_MAIL_METHOD 3
r=$(psphp "$BOOT echo $H::mail('Draco e2e', 'b', 'test');" 2>&1)
case "$r" in *never*) ok "mail switched off: not sent, and it says why";; *) ko "off: [$r]";; esac
tr=$(mktemp); chmod 666 "$tr"
"$PHP" "$FIX" "$tr" plain e2e-pass > "$tr.port" & sp=$!
for _ in $(seq 1 25); do [ -s "$tr.port" ] && break; sleep 0.2; done
setcfg PS_MAIL_METHOD 2; setcfg PS_MAIL_SERVER 127.0.0.1; setcfg PS_MAIL_SMTP_PORT "$(cat "$tr.port")"; setcfg PS_MAIL_SMTP_ENCRYPTION off; setcfg PS_MAIL_USER ''
v=$(psphp "$BOOT echo $H::mailVerdict();" 2>&1); [ "$v" = smtp ] && ok "a mail server on this machine is fine" || ko "verdict for smtp: [$v]"
r=$(psphp "$BOOT echo '[', $H::mail('Draco e2e', 'b', 'test'), ']';" 2>&1); wait $sp
[ "$r" = "[]" ] && ok "test sent through the shop's own SMTP" || ko "smtp test: [$r]"
grep -q '^RCPT TO:<' "$tr" && ok "the mail server got it" || ko "transcript: $(head -c 300 "$tr")"
n=$(psphp "$BOOT echo count(array_filter(\DracoInsomnis\Core\MailCheck::decode(\DracoInsomnis\Presta\Settings::get(\DracoInsomnis\Presta\Settings::MAIL_LOG)), fn (\$r) => \$r['subject'] === 'Draco e2e'));" 2>&1)
[ "$n" = 2 ] && ok "both attempts in the log" || ko "log rows: [$n]"
setcfg PS_MAIL_METHOD "${method:-1}"; setcfg PS_MAIL_SERVER ''; sql "DELETE FROM ps_configuration WHERE name='DRACO_MAIL_LOG'"
rm -f "$tr" "$tr.port"

echo "== password rules"
setcfg DRACO_SHIELD 0
preg() { # jar password email
  curl -s -c "$1" -b "$1" -A "$UA" -d submitCreate=1 -d id_gender=1 -d psgdpr=1 -d customer_privacy=1 -d firstname=Maria -d lastname=Garcia \
    --data-urlencode "email=$3" --data-urlencode "password=$2" "$REG"
}
jar=$(mktemp); email="maria.lab$RANDOM@example.org"
labs() { sql "SELECT COUNT(*) FROM ps_customer WHERE email='$email'"; }
setcfg DRACO_PWD_MIN 20
out=$(preg "$jar" 'Draco-Lab-2026!x' "$email"); [ "$(labs)" = 0 ] && grep -qE "at least 20 characters|al menos 20 caracteres" <<< "$out" && ok "sign-up: short password refused with the reason" || ko "min length (customers $(labs))"
setcfg DRACO_PWD_MIN 0; setcfg DRACO_PWD_BREACHED 1
out=$(preg "$jar" 'passwordpassword' "$email")
# A breach check that gets no answer in 3 s accepts the password by design; ask once more if so.
grep -qE "data breaches|filtraciones" <<< "$out" || { echo "     (no answer from Have I Been Pwned in time: once more)"; out=$(preg "$jar" 'passwordpassword' "$email"); }
[ "$(labs)" = 0 ] && grep -qE "data breaches|filtraciones" <<< "$out" && ok "sign-up: breached password refused with the reason" || ko "breached (customers $(labs))"
preg "$jar" 'Draco-Lab-2026!x' "$email" >/dev/null; [ "$(labs)" = 1 ] && ok "sign-up: good password accepted" || ko "good password (customers $(labs))"
hash=$(sql "SELECT passwd FROM ps_customer WHERE email='$email'")
out=$(curl -s -c "$jar" -b "$jar" -A "$UA" -d submitCreate=1 -d id_gender=1 -d firstname=Maria -d lastname=Garcia --data-urlencode "email=$email" \
  --data-urlencode 'password=Draco-Lab-2026!x' -d new_password=passwordpassword -d psgdpr=1 -d customer_privacy=1 "$BASE/index.php?controller=identity")
[ "$(sql "SELECT passwd FROM ps_customer WHERE email='$email'")" = "$hash" ] && grep -qE "data breaches|filtraciones" <<< "$out" && ok "account page: breached new password refused" || ko "identity change: hash ${hash:0:12} -> $(sql "SELECT LEFT(passwd,12) FROM ps_customer WHERE email='$email'"), message [$(echo "$out" | grep -oE "data breaches|filtraciones" | head -1)], notices: $(echo "$out" | grep -oE 'alert-(danger|success)[^<]*<[^>]*>[^<]{0,80}' | tr '\n' ' ' | head -c 300)"
for id in $(sql "SELECT id_customer FROM ps_customer WHERE email LIKE 'maria.lab%@example.org'"); do sql "DELETE FROM ps_customer_group WHERE id_customer=$id"; sql "DELETE FROM ps_customer WHERE id_customer=$id"; done
setcfg DRACO_PWD_BREACHED 0
rm -f "$jar"
reset

echo "== anti-copy pace"
setcfg DRACO_PACE_MODE block
setcfg DRACO_ANTICOPY_RATE_IP 10
codes=""
# Counters are per calendar minute: a burst cut in two by the minute change needs a few more.
for i in $(seq 1 25); do c=$(code "$BASE/"); codes="$codes $c"; [ "$c" = 429 ] && break; done
echo "     codes:$codes"
[[ "$codes" == *429* ]] && ok "past 10 pages a minute: 429" || ko "no 429"
[ "$(sql "SELECT COUNT(*) FROM ps_draco_events WHERE endpoint='anticopy:rate_ip'")" = 1 ] && ok "one evidence line per minute" || ko "pace evidence"
gcodes=""; for i in $(seq 1 25); do c=$(curl -s -o /dev/null -w '%{http_code}' -A 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)' "$BASE/"); gcodes="$gcodes $c"; [ "$c" = 429 ] && break; done
echo "     fake Googlebot codes:$gcodes"
[[ "$gcodes" == *429* ]] && ok "fake Googlebot is not trusted" || ko "fake googlebot never limited"
setcfg DRACO_PACE_MODE off
setcfg DRACO_ANTICOPY_RATE_IP 120
reset

echo "== media folders"
# Written on install, last in img/.htaccess: PrestaShop's own rule there already refuses .php but lets any
# name ending in .jpg through, so name.php.jpg is what tells Draco's section apart. Off: served again.
UBOOT='require "config/config.inc.php"; Module::getInstanceByName("dracoinsomnis");'
ustate() { sql "SELECT value FROM ps_configuration WHERE name='DRACO_UPLOADS_STATE'" | grep -o '"state":"[a-z_]*"' | cut -d'"' -f4; }
hta() { if [ -n "${DOCKER_SHOP:-}" ]; then docker exec "$DOCKER_SHOP" cat "$SHOPDIR/img/.htaccess" 2>/dev/null; else cat "$SHOPDIR/img/.htaccess" 2>/dev/null; fi; }
probe=$(mktemp); printf 'Draco e2e probe\n' > "$probe"
put_file "$probe" "$SHOPDIR/img/draco-e2e.php"; put_file "$probe" "$SHOPDIR/img/draco-e2e.php.jpg"; rm -f "$probe"
st=$(ustate); [ "$st" = ok ] && ok "install wrote the media folders rule (state ok)" || ko "state after install: [$st]"
[ "$(hta | grep -v '^$' | tail -1)" = '# END Draco Uploads' ] && hta | grep -q 'Require all granted' && ok "img/.htaccess: PrestaShop's rule kept, Draco's section last" || ko "img/.htaccess: $(hta | tr '\n' ' ' | head -c 300)"
[ "$(code "$BASE/img/draco-e2e.php")" = 403 ] && [ "$(code "$BASE/img/draco-e2e.php.jpg")" = 403 ] && ok "name.php and name.php.jpg in img/: 403" || ko "img/ probes: $(code "$BASE/img/draco-e2e.php") $(code "$BASE/img/draco-e2e.php.jpg")"
logo=$(sql "SELECT value FROM ps_configuration WHERE name='PS_LOGO'")
[ "$(code "$BASE/")" = 200 ] && { [ -z "$logo" ] || [ "$(code "$BASE/img/$logo")" = 200 ]; } && ok "the shop and its logo still answer" || ko "shop $(code "$BASE/") logo [$logo] $(code "$BASE/img/$logo")"
setcfg DRACO_UPLOADS_LOCK 0
r=$(psphp "$UBOOT echo \DracoInsomnis\Presta\Uploads::apply();" 2>&1)
c=$(code "$BASE/img/draco-e2e.php.jpg")
[ "$r" = off ] && ! hta | grep -q 'Draco Uploads' && [ "$c" = 200 ] && ok "switch off: section gone, name.php.jpg served again (the 403 was Draco's)" || ko "off: [$r] php.jpg $c"
setcfg DRACO_UPLOADS_LOCK 1
r=$(psphp "$UBOOT echo \DracoInsomnis\Presta\Uploads::apply();" 2>&1)
[ "$r" = ok ] && [ "$(code "$BASE/img/draco-e2e.php.jpg")" = 403 ] && ok "switch on again: refused" || ko "on again: [$r]"
del_file "$SHOPDIR/img/draco-e2e.php"; del_file "$SHOPDIR/img/draco-e2e.php.jpg"

echo "== new administrator"
# Through PrestaShop (here its command line) the e-mail goes at once; a SuperAdmin made straight in the
# database is found by the next check, which runs on a request every 10 minutes (forced here).
UB='require "config/config.inc.php"; Module::getInstanceByName("dracoinsomnis");'
[[ "$(sql "SELECT value FROM ps_configuration WHERE name='DRACO_ADMINS'")" == v1:* ]] && ok "install kept the SuperAdmins there were" || ko "no list kept on install"
sql "DELETE FROM ps_draco_events WHERE endpoint='admin:new'"
mkemp() { psphp "$UB \$e = new Employee(); \$e->firstname = 'Draco'; \$e->lastname = '$1'; \$e->email = '$2'; \$e->passwd = password_hash('Draco-e2e-2026!x', PASSWORD_BCRYPT); \$e->id_profile = $3; \$e->id_lang = (int) Configuration::get('PS_LANG_DEFAULT'); \$e->active = 1; echo (int) \$e->add();" 2>&1; }
nev() { sql "SELECT COUNT(*) FROM ps_draco_events WHERE endpoint='admin:new' AND fields LIKE '%$1%'"; }
r=$(mkemp Nuevo draco.nuevo@example.org _PS_ADMIN_PROFILE_)
[ "$(nev draco.nuevo@example.org)" = 1 ] && [ "$(nev '\"by\":\"cli\"')" = 1 ] && ok "a SuperAdmin created through PrestaShop: logged at once, from the command line" || ko "through PrestaShop: [$r] $(sql "SELECT fields FROM ps_draco_events WHERE endpoint='admin:new'")"
sql "SELECT value FROM ps_configuration WHERE name='DRACO_MAIL_LOG'" | grep -q 'A new administrator' && ok "the e-mail went to the shop's address (mail log)" || ko "no e-mail in the log"
r=$(mkemp Callado draco.sql@example.org 2)
[ "$(nev draco.sql@example.org)" = 0 ] && ok "an employee who is not SuperAdmin is no news" || ko "non-admin employee reported"
sql "UPDATE ps_employee SET id_profile=$(psphp "$UB echo _PS_ADMIN_PROFILE_;") WHERE email='draco.sql@example.org'"
setcfg DRACO_ADMINS_AT 0
code "$BASE/" >/dev/null
[ "$(nev draco.sql@example.org)" = 1 ] && [ "$(nev '\"by\":\"timer\"')" = 1 ] && ok "made SuperAdmin straight in the database: found by the next check" || ko "SQL SuperAdmin not found: $(sql "SELECT fields FROM ps_draco_events WHERE endpoint='admin:new'")"
setcfg DRACO_ADMINS_AT 0; code "$BASE/" >/dev/null
[ "$(nev draco.sql@example.org)" = 1 ] && ok "told once" || ko "told twice"
for id in $(sql "SELECT id_employee FROM ps_employee WHERE email LIKE 'draco.%@example.org'"); do psphp "$UB (new Employee($id))->delete();" >/dev/null 2>&1; done
sql "DELETE FROM ps_employee WHERE email LIKE 'draco.%@example.org'"
reset

echo "== done: $pass ok, $fail failed"
[ "$fail" = 0 ]
