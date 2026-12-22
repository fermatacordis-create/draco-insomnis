#!/usr/bin/env bash
# Builds the installable ZIP: only what WordPress needs, without development files.
# Usage: bin/build-zip.sh [output-dir]   (default: ./dist)
#   WPORG=1 bin/build-zip.sh [output-dir]  the WordPress.org upload: the same files, under another name. It
#   carries the plugin's own translations too: they fill what the language packs of translate.wordpress.org
#   lack (src/Languages.php), and nothing calls load_plugin_textdomain().
set -euo pipefail
cd "$(dirname "$0")/.."
version=$(sed -n 's/^ \* Version: *//p' draco-insomnis.php | tr -d '[:space:]')
stable=$(sed -n 's/^Stable tag: *//p' readme.txt | tr -d '[:space:]')
if [ "$version" != "$stable" ]; then
  echo "Version ($version) and Stable tag ($stable) differ" >&2
  exit 1
fi
out="${1:-dist}"
mkdir -p "$out"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/draco-insomnis"
cp -r draco-insomnis.php uninstall.php readme.txt LICENSE src languages assets "$tmp/draco-insomnis/"
# Engine parts only the other CMS editions use (they download with their own HTTP code); WordPress
# has its own versions on its HTTP API.
rm -f "$tmp/draco-insomnis/src/Core/GeoUpdate.php" "$tmp/draco-insomnis/src/Core/Passwords.php" "$tmp/draco-insomnis/src/Core/TestProbe.php" "$tmp/draco-insomnis/src/Core/AbuseLookup.php" "$tmp/draco-insomnis/src/Core/UploadsLock.php" "$tmp/draco-insomnis/src/Core/AdminWatch.php"
name="draco-insomnis-wordpress-$version.zip"
if [ "${WPORG:-}" = "1" ]; then
  name="draco-insomnis-wordpress-org-$version.zip"
fi
zip_path="$(cd "$out" && pwd)/$name"
rm -f "$zip_path"
(cd "$tmp" && zip -qr "$zip_path" draco-insomnis)
echo "$zip_path"
