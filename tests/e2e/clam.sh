#!/usr/bin/env bash
# End-to-end test of uploads through ClamAV in Draco Insomnis Server (docs/adr/0008), against an app whose
# upload.php says how many files it received, and a clamd with the test signatures of tests/e2e/clamd.
#   BASE=http://127.0.0.1:8080 DRACO="docker exec app draco" SUDO="docker exec app" CLAM=tcp://clamd:3310 \
#   CLAMD_STOP="docker stop clamd" CLAMD_START="docker start clamd" tests/e2e/clam.sh
set -uo pipefail
: "${BASE:?BASE is required}" "${DRACO:?DRACO is required}" "${CLAM:?CLAM is required}"
SUDO="${SUDO-sudo}"
STATE="${STATE:-/var/lib/draco-insomnis}"
WEBROOT="${WEBROOT:-/var/www/html}"
pass=0; fail=0
ok() { echo "  OK   $1"; pass=$((pass+1)); }
ko() { echo "  FAIL $1"; fail=$((fail+1)); }
q() { $SUDO php -r '$f = glob($argv[2] . "/u*/draco.sqlite"); $db = new PDO("sqlite:" . $f[0]); foreach ($db->query($argv[1])->fetchAll(PDO::FETCH_NUM) as $r) echo implode("|", $r), "\n";' "$1" "$STATE"; }
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
# The test files are made here: EICAR from base64, the "web shell" from a marker (see tests/e2e/clamd).
printf '%s' 'WDVPIVAlQEFQWzRcUFpYNTQoUF4pN0NDKTd9JEVJQ0FSLVNUQU5EQVJELUFOVElWSVJVUy1URVNULUZJTEUhJEgrSCo=' | base64 -d > "$T/eicar.txt"
printf '<?php /* DRACO_TEST_WEB_SHELL_MARKER */ echo 1;\n' > "$T/shell.php"
printf 'a harmless text\n' > "$T/clean.txt"
(cd "$T" && python3 -c 'import zipfile; z = zipfile.ZipFile("plugin.zip", "w", zipfile.ZIP_DEFLATED); z.write("clean.txt", "plugin/readme.txt"); z.write("shell.php", "plugin/inc/x.php"); z.close()')
up() { curl -s -o "$T/body" -w '%{http_code}' -A 'Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0' "$@" "$BASE/upload.php"; }
last() { q "SELECT endpoint, verdict, reasons FROM events ORDER BY id DESC LIMIT 1"; }
$DRACO set clam_socket "$CLAM" >/dev/null
$DRACO set waf_mode log >/dev/null
q "DELETE FROM events" >/dev/null 2>&1

echo "== clamd seen"
st=$($DRACO clam); sed 's/^/     /' <<< "$st"
grep -q 'ClamAV ' <<< "$st" && ok "draco clam finds clamd and its engine" || ko "draco clam: $st"

echo "== off (the default): nothing is scanned"
$DRACO set clam_mode off >/dev/null
c=$(up -F "f=@$T/eicar.txt"); [ "$c" = 200 ] && grep -q 'got 1' "$T/body" && ok "upload reaches the app" || ko "off: $c $(cat "$T/body")"
[ -z "$(q "SELECT 1 FROM events WHERE endpoint LIKE 'clam%'")" ] && ok "nothing written down" || ko "off wrote events"

echo "== log"
$DRACO set clam_mode log >/dev/null
c=$(up -F "f=@$T/eicar.txt"); [ "$c" = 200 ] && grep -q 'got 1' "$T/body" && ok "infected upload still reaches the app" || ko "log: $c"
r=$(last); [[ "$r" == "clam:upload|doubtful|clam_Draco.Test.EICAR"* ]] && ok "written down: $r" || ko "log row: $r"

echo "== block"
$DRACO set clam_mode block >/dev/null
c=$(up -F "f=@$T/eicar.txt"); [ "$c" = 403 ] && ok "infected upload gets 403" || ko "block: $c"
grep -q 'got' "$T/body" && ko "the app ran" || ok "the app never ran"
grep -qi 'antivirus' "$T/body" && ok "the page says the antivirus refused a file" || ko "403 page: $(head -c 200 "$T/body")"
r=$(last); [[ "$r" == "clam:upload|bot|clam_Draco.Test.EICAR"* ]] && ok "written down: $r" || ko "block row: $r"
c=$(up -F "f=@$T/clean.txt"); [ "$c" = 200 ] && grep -q 'got 1' "$T/body" && ok "clean upload passes" || ko "clean: $c"
c=$(up -F "docs[]=@$T/clean.txt" -F "docs[]=@$T/shell.php" -F "name=x"); [ "$c" = 403 ] && ok "one bad file among several (nested field) stops the request" || ko "nested: $c"
c=$(up -F "f=@$T/plugin.zip"); [ "$c" = 403 ] && ok "a web shell inside a ZIP is found" || ko "zip: $c"
c=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/upload.php?x=1"); [ "$c" = 200 ] && ok "requests without files are not touched" || ko "no files: $c"

if [ -n "${CLAMD_STOP:-}" ]; then
  echo "== clamd down: uploads go through"
  eval "$CLAMD_STOP" >/dev/null
  c=$(up -F "f=@$T/eicar.txt"); [ "$c" = 200 ] && ok "fails open (200)" || ko "down: $c"
  r=$(last); [[ "$r" == "clam:error|error|"* ]] && ok "written down once: $r" || ko "down row: $r"
  up -F "f=@$T/eicar.txt" >/dev/null
  [ "$(q "SELECT COUNT(*) FROM events WHERE endpoint='clam:error'")" = 1 ] && ok "only once an hour" || ko "error rows: $(q "SELECT COUNT(*) FROM events WHERE endpoint='clam:error'")"
  $DRACO scan "$WEBROOT" >/dev/null 2>&1; [ $? = 2 ] && ok "draco scan says clamd is not there (exit 2)" || ko "scan without clamd"
  eval "$CLAMD_START" >/dev/null; sleep "${CLAMD_WAIT:-8}"
fi

echo "== draco scan"
$SUDO sh -c "mkdir -p $WEBROOT/scan-test/sub && printf 'hello\n' > $WEBROOT/scan-test/a.txt"
out=$($DRACO scan "$WEBROOT/scan-test"); code=$?
[ $code = 0 ] && ok "clean folder: exit 0 · $(tail -1 <<< "$out")" || ko "clean scan $code: $out"
docker cp "$T/shell.php" "${APP:-app}:$WEBROOT/scan-test/sub/x.php" 2>/dev/null || $SUDO cp "$T/shell.php" "$WEBROOT/scan-test/sub/x.php"
out=$($DRACO scan "$WEBROOT/scan-test"); code=$?
[ $code = 1 ] && grep -q 'FOUND  Draco.Test.WebShell' <<< "$out" && ok "web shell found: exit 1 · $(grep FOUND <<< "$out")" || ko "scan $code: $out"
grep -q 'Nothing was moved' <<< "$out" && ok "nothing moved, says so" || ko "scan wording"
j=$($DRACO scan "$WEBROOT/scan-test" --json); grep -q '"infected": 1' <<< "$j" && ok "--json counts it" || ko "json: $j"
$SUDO rm -rf "$WEBROOT/scan-test"
st=$($DRACO status); grep -q 'Uploads through ClamAV: block (ClamAV' <<< "$st" && ok "draco status shows it" || ko "status: $(grep -i clam <<< "$st")"
$DRACO set clam_mode off >/dev/null

echo
echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
