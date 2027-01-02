# ADR 0025 — Plugins that publish their own official list

- **Status:** ACCEPTED by the owner, 2027-01-02 («sí, prepara el cambio en Draco y las huellas»).
- **Scope:** Draco Insomnis for WordPress, standalone and bundled in OPNV WP. How Vigía compares a plugin that is not on WordPress.org.
- **Follows:** ADR 0004 (plugin files against WordPress.org) and ADR 0024 (the origin of each change).

## Context

Vigía compares a plugin with its release through `downloads.wordpress.org/plugin-checksums/<slug>/<version>.json`. A plugin that is not on WordPress.org is «not checked». OPNV is one of them. So every automatic update of OPNV showed as «Automatic, done by a scheduled task: there is no official copy to compare it with» (ADR 0024, origin `declared`), in every site of the fleet. On 2-Jan-2027 the owner asked that Draco check it against the official release instead of listing it.

On 2-Jan-2027 the 4,587 files of OPNV 1.0.517 installed in opnv.systems and masajesmenorca.es were the same as the ZIP's, with none missing or extra. OPNV writes nothing inside its own folder, so a comparison gives no false alarms.

## Decision

1. **A fixed list of plugins with their own list**, in the code (`PluginFiles::OWN`): the plugin's folder, and the address where the list of each version is. It is never a setting of the site or a filter: whoever gets into a site cannot point Draco at a list of their own. For now there is one: `optimizador-pro-notoriusvision` → `https://downloads.notoriusvision.com/opnv/wp-swnv/checksums/<version>.json`.
2. **Same shape as WordPress.org's answer** (`plugin`, `version`, `files` with `sha256`), so the same code reads both and the comparison is the same. Only `source` differs: it is empty, because the files are not published one by one.
3. **A version whose list is not published** (404) is «not checked», as before, and the answer is kept for a week.
4. **«Replace with the official copy»** cannot fetch one file of such a plugin, so it says so (`PluginReplace::NO_COPY`) and changes nothing. The person reinstalls the plugin from its official download.

## Consequences

- An automatic update of OPNV whose files match the list is «Automatic update, matches the official copy» (origin `official`), no longer a listed change. A modified code file, or a PHP file the release does not have, is a finding, as for a WordPress.org plugin.
- The release of OPNV publishes the list next to the ZIP (`scripts/lib/opnv_checksums.py`, called by `scripts/build-opnv-wp-zip.sh` in the OPNV repository).
- Adding another plugin means a new version of Draco. That is deliberate.
