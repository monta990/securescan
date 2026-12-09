#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUTPUT_DIR="${1:-$ROOT/dist}"

# Keep gettext binaries and the template synchronized with the editable catalogs.
python3 "$ROOT/tools/compile_locales.py"
VERSION="$(sed -n "s/.*PLUGIN_SECURESCAN_VERSION', *'\\([^']*\\)'.*/\\1/p" "$ROOT/setup.php" | head -n 1)"

if [[ ! "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "Invalid release version: ${VERSION:-<empty>}" >&2
    exit 1
fi

mkdir -p "$OUTPUT_DIR"
OUTPUT_DIR="$(cd "$OUTPUT_DIR" && pwd)"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$STAGE/securescan"

for item in setup.php hook.php plugin.xml LICENSE README.md CHANGELOG.md logo.png config.png src templates locales public; do
    [[ -e "$ROOT/$item" ]] || { echo "Missing required release item: $item" >&2; exit 1; }
    cp -a "$ROOT/$item" "$STAGE/securescan/"
done

for required in \
    securescan/setup.php \
    securescan/hook.php \
    securescan/plugin.xml \
    securescan/LICENSE \
    securescan/src/Antivirus.php \
    securescan/src/VirusTotal.php \
    securescan/src/VirusTotalRequestLimiter.php \
    securescan/src/Controller/VirusTotalScanController.php \
    securescan/templates/config.html.twig \
    securescan/public/js/securescan-wait.js \
    securescan/public/css/securescan-wait.css \
    securescan/public/css/securescan-config.css \
    securescan/locales/en_GB.mo \
    securescan/locales/es_MX.mo \
    securescan/locales/fr_FR.mo \
    securescan/locales/pt_BR.mo; do
    [[ -f "$STAGE/$required" ]] || { echo "Required runtime file missing: $required" >&2; exit 1; }
done

python3 "$ROOT/tools/validate-plugin-xml.py"
ARCHIVE="$OUTPUT_DIR/securescan-$VERSION.zip"
rm -f "$ARCHIVE" "$ARCHIVE.sha256"
(cd "$STAGE" && zip -qr "$ARCHIVE" securescan)
unzip -t "$ARCHIVE" >/dev/null

# GLPI must see the plugin under the exact folder name "securescan".
# Never let the repository/release name leak into the installable ZIP path.
ARCHIVE_ENTRIES="$(unzip -Z1 "$ARCHIVE")"
TOP_LEVEL_ITEMS="$(printf '%s\\n' "$ARCHIVE_ENTRIES" | awk -F/ 'NF { print $1 }' | sort -u)"
if [[ "$TOP_LEVEL_ITEMS" != "securescan" ]]; then
    echo "Installer root must contain only securescan/, found: $TOP_LEVEL_ITEMS" >&2
    exit 1
fi
if ! grep -Fxq 'securescan/setup.php' <<<"$ARCHIVE_ENTRIES"; then
    echo "Installer is missing securescan/setup.php at the expected path." >&2
    exit 1
fi

# The installer contains exactly one top-level folder and no development assets.
if unzip -Z1 "$ARCHIVE" | grep -Eq '^(tests|tools|scripts|.github)(/|$)|^securescan/(tests|tools|scripts|.github)(/|$)|^securescan/HANDOFF[.]md$'; then
    echo "Development-only files leaked into the installer." >&2
    exit 1
fi
if ! unzip -Z1 "$ARCHIVE" | grep -q '^securescan/setup.php$'; then
    echo "Installer is missing its securescan/ root folder." >&2
    exit 1
fi
(cd "$OUTPUT_DIR" && sha256sum "$(basename "$ARCHIVE")" > "$(basename "$ARCHIVE").sha256")

echo "Created and validated $ARCHIVE"
echo "SHA-256: $(cut -d ' ' -f1 "$ARCHIVE.sha256")"
