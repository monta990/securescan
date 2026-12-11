#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
EXPECTED_PHP="${1:-}"
ACTUAL_PHP="$(php -r 'echo PHP_MAJOR_VERSION . "." . PHP_MINOR_VERSION;')"

if [[ -n "$EXPECTED_PHP" && "$ACTUAL_PHP" != "$EXPECTED_PHP" ]]; then
    echo "Expected PHP $EXPECTED_PHP but running PHP $ACTUAL_PHP" >&2
    exit 1
fi

cd "$ROOT"

while IFS= read -r -d '' file; do
    php -l "$file" >/dev/null || exit 1
done < <(find . -type f -name '*.php' -not -path './vendor/*' -print0)
echo "PHP syntax checks passed on PHP $ACTUAL_PHP"

python3 tools/compile_locales.py
python3 tools/validate-plugin-xml.py
php tests/validate-release.php
while IFS= read -r -d '' test_file; do
    php "$test_file"
done < <(find tests -maxdepth 1 -type f -name '*Test.php' -print0 | sort -z)

node --check public/js/securescan-wait.js
echo "JavaScript syntax checks passed"
