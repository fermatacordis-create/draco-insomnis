# A clamd for the tests (docs/adr/0008): the real ClamAV daemon from Debian, listening on TCP 3310, with
# two test-only signatures instead of the 300 MB official database, so the tests never depend on that
# download: the EICAR test file, and a PHP "web shell" made of a marker string.
FROM debian:bookworm-slim
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends clamav-daemon ca-certificates >/dev/null \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /run/clamav && chown clamav:clamav /run/clamav \
 && rm -f /var/lib/clamav/*.cvd /var/lib/clamav/*.cld
# EICAR is built here from base64, so no file of the repository holds it (desktop antivirus would delete it).
RUN printf '%s' 'WDVPIVAlQEFQWzRcUFpYNTQoUF4pN0NDKTd9JEVJQ0FSLVNUQU5EQVJELUFOVElWSVJVUy1URVNULUZJTEUhJEgrSCo=' | base64 -d > /tmp/e \
 && echo "$(md5sum /tmp/e | cut -d' ' -f1):$(stat -c%s /tmp/e):Draco.Test.EICAR" > /var/lib/clamav/draco-test.hdb \
 && echo "Draco.Test.WebShell:0:*:$(printf '%s' 'DRACO_TEST_WEB_SHELL_MARKER' | od -An -tx1 | tr -d ' \n')" > /var/lib/clamav/draco-test.ndb \
 && rm /tmp/e && chown clamav:clamav /var/lib/clamav/* \
 && printf 'Foreground yes\nTCPSocket 3310\nTCPAddr 0.0.0.0\nLocalSocket /run/clamav/clamd.ctl\nLocalSocketMode 666\nUser clamav\nDatabaseDirectory /var/lib/clamav\nScanArchive yes\nStreamMaxLength 25M\nLogTime yes\n' > /etc/clamav/clamd.conf
EXPOSE 3310
CMD ["clamd", "--foreground=true"]
