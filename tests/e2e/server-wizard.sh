#!/usr/bin/env bash
# End-to-end test of the web set-up (docs/adr/0014) on a real web server with Draco Insomnis Server
# installed and enabled, after tests/e2e/server.sh. Plain HTTP on 127.0.0.1 stands for HTTPS through a
# local proxy (X-Forwarded-Proto from a trusted address), which is also case 14 of the baseline.
#   BASE=http://127.0.0.1 ROOT=/var/www/html tests/e2e/server-wizard.sh
set -uo pipefail
: "${BASE:?BASE is required}"
ROOT="${ROOT:-/var/www/html}"
STATE="${STATE:-/var/lib/draco-insomnis}"
INI="${INI:-/etc/draco-insomnis/draco.ini}"
here=$(cd "$(dirname "$0")/../.." && pwd)
pass=0; fail=0
ok() { echo "  OK   $1"; pass=$((pass+1)); }
ko() { echo "  FAIL $1"; fail=$((fail+1)); }
H=(-H 'X-Forwarded-Proto: https' -H 'X-Forwarded-For: 203.0.113.9')
val() { grep -o "name=\"$2\" value=\"[^\"]*\"" <<< "$1" | head -1 | sed 's/.*value="\([^"]*\)"/\1/'; }
# One request: prints the status on the first line, the headers, then the body.
req() { curl -s -i "$@"; }
status() { head -1 <<< "$1" | awk '{print $2}'; }
cookie_of() { grep -i '^Set-Cookie: __Host-draco_wizard=' <<< "$1" | sed 's/^[^=]*=\([a-f0-9]*\);.*/\1/' | head -1; }
upload() { local t; t="wizardsetupdraco-$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' | head -c 20).php"; sudo cp "$here/server/wizard/wizardsetupdraco.php" "$ROOT/$t"; sudo chown www-data: "$ROOT/$t"; echo "$t"; }
codes() { sudo sh -c "cat $STATE/u*/outbox/*.json 2>/dev/null" | php -r '$o=[]; foreach (preg_split("/(?<=\})(?=\{)/", stream_get_contents(STDIN)) as $j) { $m=json_decode($j, true); if ($m && preg_match("/(\d{6})/", $m["body"], $c)) { $o[$m["to"]] = $c[1]; } } foreach (["a","b","c"] as $k) echo $o["$k@example.test"] ?? "", " ";'; }
clear_mail() { sudo sh -c "rm -f $STATE/u*/outbox/*.json"; }

# The site's folder as the FTP user would have it: the PHP user may write there.
sudo chown www-data: "$ROOT"
# A mailbox that does not exist: the set-up queues its mail, where this test reads the codes.
sudo draco set smtp_host smtp.invalid >/dev/null
sudo draco set smtp_from draco@example.test >/dev/null
sudo draco set proxy_header "" >/dev/null

echo "== the ticket is signed and does nothing by itself"
php -r 'require "'"$here"'/server/autoload.php"; exit(\DracoInsomnis\Server\WizardFiles::ticketValid(file_get_contents("'"$here"'/server/wizard/wizardsetupdraco.php")) ? 0 : 1);' && ok "the repository's ticket checks with the public key" || ko "ticket signature"
T=$(upload)

echo "== 13 and 14: only HTTPS"
r=$(req "$BASE/$T"); [ "$(status "$r")" = 404 ] && ok "plain HTTP: 404" || ko "plain HTTP: $(status "$r")"
r=$(req "${H[@]}" "$BASE/$T"); [ "$(status "$r")" = 404 ] && ok "X-Forwarded-Proto without a proxy in draco.ini: 404" || ko "forged proto: $(status "$r")"
sudo draco set proxy_header xff >/dev/null
r=$(req "${H[@]}" "$BASE/$T"); [ "$(status "$r")" = 200 ] && ok "through the declared local proxy: 200" || ko "proxied: $(status "$r")"
grep -qi '^Referrer-Policy: same-origin' <<< "$r" && ok "no Referer may carry the address to another site" || ko "referrer policy"

echo "== 9: key and fingerprint answer nothing"
for f in draco-llave.php .draco-huella.php; do
  echo '<?php echo "leak";' | sudo tee "$ROOT/$f" >/dev/null
  r=$(req "${H[@]}" "$BASE/$f"); [ "$(status "$r")" = 404 ] && ! grep -q leak <<< "$r" && ok "$f: 404, empty" || ko "$f: $(status "$r")"
  sudo rm -f "$ROOT/$f"
done

echo "== 1, 3, 11, 12: a first set-up"
r=$(req "${H[@]}" "$BASE/$T"); nonce=$(val "$r" draco_start)
r=$(req "${H[@]}" -d "draco_start=$nonce" "$BASE/$T"); C=$(cookie_of "$r"); csrf=$(val "$r" draco_csrf)
[ -n "$C" ] && ok "Start keeps the set-up (cookie)" || ko "no cookie"
grep -q 'name="waf_mode" value="log" checked' <<< "$r" && grep -q 'name="pace_mode" value="log" checked' <<< "$r" && ok "12: everything in log" || ko "defaults"
r2=$(req "${H[@]}" -d "draco_start=$nonce" "$BASE/$T"); [ "$(status "$r2")" = 404 ] && ok "3: a second browser gets 404" || ko "second browser $(status "$r2")"
r2=$(req "${H[@]}" -H "Cookie: __Host-draco_wizard=$C" -d "draco_csrf=bad&draco_action=settings" "$BASE/$T"); [ "$(status "$r2")" = 404 ] && ok "11: a bad CSRF token: 404" || ko "csrf $(status "$r2")"
form="draco_action=settings&waf_mode=log&pace_mode=log&lang=en&admin_ips=203.0.113.9&email1=a@example.test&email2=b@example.test&email3=c@example.test"
r=$(req "${H[@]}" -H "Cookie: __Host-draco_wizard=$C" -d "draco_csrf=$csrf&$form" "$BASE/$T"); csrf=$(val "$r" draco_csrf)
grep -q 'name="code3"' <<< "$r" && ok "three codes asked" || ko "codes page"
read -r c1 c2 c3 <<< "$(codes)"
[ -n "$c3" ] && ok "a mail with a code and draco-llave.zip queued for each address" || ko "mail queued"
r=$(req "${H[@]}" -H "Cookie: __Host-draco_wizard=$C" -d "draco_csrf=$csrf&draco_action=codes&code1=$c1&code2=$c2&code3=000000" "$BASE/$T"); csrf=$(val "$r" draco_csrf)
grep -q 'class="err"' <<< "$r" && ok "2: two codes of three do not save" || ko "2 of 3"
r=$(req "${H[@]}" -H "Cookie: __Host-draco_wizard=$C" -d "draco_csrf=$csrf&draco_action=codes&code1=$c1&code2=$c2&code3=$c3" "$BASE/$T")
grep -q 'http-equiv="refresh"' <<< "$r" && ok "three codes: waits for root" || ko "applying page"
sudo draco wizard run
grep -q '^\[site:127.0.0.1\]' "$INI" && ok "root wrote [site:127.0.0.1]" || ko "no site section"
sudo grep -A9 '^\[site:127.0.0.1\]' "$INI" | grep -q 'notify = "a@example.test, b@example.test, c@example.test"' && ok "the three addresses get Draco's warnings" || ko "notify"
[ -f "$ROOT/.draco-huella.php" ] && ok "fingerprint next to the ticket" || ko "no fingerprint"
r=$(req "${H[@]}" -H "Cookie: __Host-draco_wizard=$C" "$BASE/$T")
grep -q '<h1>Done</h1>' <<< "$r" && ok "the page says Done" || ko "done page"
[ ! -f "$ROOT/$T" ] && ok "Save and close deleted the ticket" || ko "ticket still there"
r=$(req "${H[@]}" -H "Cookie: __Host-draco_wizard=$C" "$BASE/$T"); [ "$(status "$r")" = 404 ] && ok "the address is gone" || ko "after close $(status "$r")"
KEY=$(sudo sh -c "cat $STATE/u*/outbox/*.json" | php -r 'foreach (preg_split("/(?<=\})(?=\{)/", stream_get_contents(STDIN)) as $j) { $m=json_decode($j, true); if ($m) { $z=base64_decode($m["files"][0]["data"]); $n=unpack("v", substr($z, 26, 2))[1]; $s=unpack("V", substr($z, 22, 4))[1]; echo substr($z, 30 + $n, $s); break; } }')
clear_mail
grep -q '^draco-key: 1' <<< "$KEY" && ok "the zip holds draco-llave.php" || ko "zip content"

echo "== 5: without the key, or with another, nothing; the fifth time the ticket goes"
T=$(upload)
r=$(req "${H[@]}" "$BASE/$T"); [ "$(status "$r")" = 404 ] && ok "no key: 404" || ko "no key $(status "$r")"
php -r 'require "'"$here"'/server/autoload.php"; echo \DracoInsomnis\Server\WizardFiles::keyFile("127.0.0.1", \DracoInsomnis\Server\WizardFiles::newKey());' | sudo tee "$ROOT/draco-llave.php" >/dev/null
for i in 2 3 4 5; do req "${H[@]}" "$BASE/$T" >/dev/null; done
[ ! -f "$ROOT/$T" ] && ok "five wrong attempts delete the ticket" || ko "ticket after 5"

echo "== 4: again with the key from the e-mail"
T=$(upload); printf '%s' "$KEY" | sudo tee "$ROOT/draco-llave.php" >/dev/null
r=$(req "${H[@]}" "$BASE/$T"); grep -q 'Your key is right' <<< "$r" && ok "the key opens it" || ko "key $(status "$r")"
r=$(req "${H[@]}" -d "draco_start=$(val "$r" draco_start)" "$BASE/$T"); C=$(cookie_of "$r"); csrf=$(val "$r" draco_csrf)
r=$(req "${H[@]}" -H "Cookie: __Host-draco_wizard=$C" -d "draco_csrf=$csrf&${form/waf_mode=log/waf_mode=block}" "$BASE/$T"); csrf=$(val "$r" draco_csrf)
read -r c1 c2 c3 <<< "$(codes)"; clear_mail
req "${H[@]}" -H "Cookie: __Host-draco_wizard=$C" -d "draco_csrf=$csrf&draco_action=codes&code1=$c1&code2=$c2&code3=$c3" "$BASE/$T" >/dev/null
sudo draco wizard run
sudo grep -A9 '^\[site:127.0.0.1\]' "$INI" | grep -q 'waf_mode = "block"' && ok "the new settings are written" || ko "again: settings"
req "${H[@]}" -H "Cookie: __Host-draco_wizard=$C" "$BASE/$T" >/dev/null
[ ! -f "$ROOT/$T" ] && [ ! -f "$ROOT/draco-llave.php" ] && ok "ticket and key deleted" || ko "files after again"

echo "== 6: the key is lost; deleting the fingerprint starts afresh"
sudo rm -f "$ROOT/.draco-huella.php"
T=$(upload)
r=$(req "${H[@]}" "$BASE/$T"); grep -q 'Whoever presses' <<< "$r" && ok "a first set-up again" || ko "afresh $(status "$r")"

echo "== 7: expiry, by root's timer too"
r=$(req "${H[@]}" -d "draco_start=$(val "$r" draco_start)" "$BASE/$T")
# As if an hour had gone by.
sudo php -r 'foreach (glob($argv[1] . "/u*/wizard/*.json") as $f) { if (preg_match("/^[a-f0-9]{24}\.json$/", basename($f))) { $s = json_decode(file_get_contents($f), true); $s["created"] -= 4000; $s["last"] -= 4000; file_put_contents($f, json_encode($s)); } }' "$STATE"
sudo draco wizard run
[ ! -f "$ROOT/$T" ] && ok "an expired ticket is deleted by root" || ko "expired ticket"

echo "== 8: an unsigned ticket never runs"
T="wizardsetupdraco-$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n' | head -c 20).php"
sed 's/exit;/echo "ran";/' "$here/server/wizard/wizardsetupdraco.php" | sudo tee "$ROOT/$T" >/dev/null; sudo chown www-data: "$ROOT/$T"
r=$(req "${H[@]}" "$BASE/$T"); [ "$(status "$r")" = 404 ] && ! grep -qx 'ran' <<< "$(tr -d '\r' <<< "$r")" && ok "changed ticket: 404, never ran" || ko "unsigned $(status "$r")"
[ ! -f "$ROOT/$T" ] && ok "and deleted" || ko "unsigned still there"

echo "== bypasses"
T=$(upload)
r=$(req "${H[@]}" "$BASE/$T/x"); [ "$(status "$r")" = 200 ] || [ "$(status "$r")" = 404 ] && ! grep -q 'draco-wizard: 1' <<< "$r" && ok "PATH_INFO never shows the ticket" || ko "path info"
r=$(req "${H[@]}" "$BASE/${T^^}"); ! grep -q 'draco-wizard' <<< "$r" && ok "upper case: nothing" || ko "upper"
r=$(req "${H[@]}" "$BASE/sub/../$T"); [ "$(status "$r")" != 500 ] && ok "dot-dot path: $(status "$r")" || ko "dotdot"
sudo draco wizard
sudo rm -f "$ROOT"/wizardsetupdraco-*.php "$ROOT/.draco-huella.php" "$ROOT/draco-llave.php"
sudo draco set proxy_header "" >/dev/null

echo
echo "web set-up end to end: $pass passed, $fail failed"
[ "$fail" = 0 ]
