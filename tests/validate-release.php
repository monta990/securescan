<?php

declare(strict_types=1);

$root = dirname(__DIR__);
$errors = [];

$read = static function (string $path) use ($root, &$errors): string {
    $fullPath = $root . DIRECTORY_SEPARATOR . $path;
    if (!is_file($fullPath) || !is_readable($fullPath)) {
        $errors[] = "Missing or unreadable: {$path}";
        return '';
    }

    $contents = file_get_contents($fullPath);
    return is_string($contents) ? $contents : '';
};

$setup = $read('setup.php');
$xml = $read('plugin.xml');
$readme = $read('README.md');
$workflow = $read('.github/workflows/ci.yml');
$releaseWorkflow = $read('.github/workflows/release.yml');
$runner = $read('tools/run-cli-tests.sh');
$package = $read('scripts/package.sh');

$readConstant = static function (string $name) use ($setup): ?string {
    $pattern = "/define\\('" . preg_quote($name, '/') . "',\\s*'([^']+)'\\)/";
    return preg_match($pattern, $setup, $matches) === 1 ? $matches[1] : null;
};

$version = $readConstant('PLUGIN_SECURESCAN_VERSION');
$minGlpi = $readConstant('PLUGIN_SECURESCAN_MIN_GLPI_VERSION');
$maxGlpi = $readConstant('PLUGIN_SECURESCAN_MAX_GLPI_VERSION');
$minPhp = $readConstant('PLUGIN_SECURESCAN_MIN_PHP_VERSION');

if ($version === null || preg_match('/^[0-9]+\\.[0-9]+\\.[0-9]+$/', $version) !== 1) {
    $errors[] = 'setup.php must expose a semantic PLUGIN_SECURESCAN_VERSION.';
}

if ($minGlpi === null || $maxGlpi === null || $minPhp === null) {
    $errors[] = 'setup.php is missing a GLPI/PHP compatibility constant.';
}

if ($minPhp !== null) {
    $minimumPhpParts = explode('.', $minPhp);
    $minimumPhpMajorMinor = implode('.', array_slice($minimumPhpParts, 0, 2));

    $xmlPhpMinimums = [];
    if (preg_match_all('/Requires PHP\s+([0-9]+\.[0-9]+)(?:\.[0-9]+)?\s+or newer/i', $xml, $matches) > 0) {
        $xmlPhpMinimums = array_merge($xmlPhpMinimums, $matches[1]);
    }
    if (preg_match_all('/Requiere PHP\s+([0-9]+\.[0-9]+)(?:\.[0-9]+)?\s+o posterior/i', $xml, $matches) > 0) {
        $xmlPhpMinimums = array_merge($xmlPhpMinimums, $matches[1]);
    }
    if (count($xmlPhpMinimums) !== 2
        || array_filter($xmlPhpMinimums, static fn (string $value): bool => $value !== $minimumPhpMajorMinor) !== []
    ) {
        $errors[] = 'plugin.xml English and Spanish PHP minimums must match PLUGIN_SECURESCAN_MIN_PHP_VERSION.';
    }

    $readmePhpMinimums = [];
    // Match the minimum wherever it is published in README, including the
    // requirements table, prose variants such as "PHP 8.2+", and the badge.
    if (preg_match_all('/PHP(?:\\s+is)?(?:[^A-Za-z0-9]{0,12})\\s*(?:≥|>=)?\\s*([0-9]+\\.[0-9]+)(?:\\.[0-9]+)?(?=\\s*(?:\\+|or\\s+newer|\\||\\*\\*|$))/im', $readme, $matches) > 0) {
        $readmePhpMinimums = array_merge($readmePhpMinimums, $matches[1]);
    }
    if (preg_match_all('/PHP-.*?%3E%3D([0-9]+\\.[0-9]+)/i', $readme, $matches) > 0) {
        $readmePhpMinimums = array_merge($readmePhpMinimums, $matches[1]);
    }
    if (count($readmePhpMinimums) < 4
        || array_filter($readmePhpMinimums, static fn (string $value): bool => $value !== $minimumPhpMajorMinor) !== []
    ) {
        $errors[] = 'Every README PHP minimum declaration, including the requirements table and badge, must match PLUGIN_SECURESCAN_MIN_PHP_VERSION.';
    }
}
libxml_use_internal_errors(true);
$manifest = simplexml_load_string($xml, SimpleXMLElement::class, LIBXML_NONET);
libxml_clear_errors();

if ($manifest === false) {
    $errors[] = 'plugin.xml is not well-formed XML.';
} else {
    $expectedElements = [
        'name',
        'key',
        'state',
        'logo',
        'description',
        'homepage',
        'download',
        'issues',
        'readme',
        'authors',
        'versions',
        'langs',
        'license',
        'tags',
        'screenshots',
    ];
    $actualElements = [];
    foreach ($manifest->children() as $element => $value) {
        $actualElements[] = $element;
    }
    if ($actualElements !== $expectedElements) {
        $errors[] = 'plugin.xml catalog elements are missing or out of order.';
    }

    if ((string) ($manifest->key ?? '') !== 'securescan' || (string) ($manifest->state ?? '') !== 'stable') {
        $errors[] = 'plugin.xml key or state does not match the plugin identity.';
    }

    foreach (['short', 'long'] as $section) {
        foreach (['en', 'es'] as $language) {
            if (!isset($manifest->description->{$section}->{$language})
                || trim((string) $manifest->description->{$section}->{$language}) === ''
            ) {
                $errors[] = "plugin.xml {$section} description is missing for {$language}.";
            }
        }
    }

    if (!isset($manifest->authors->author) || count($manifest->authors->author) < 1) {
        $errors[] = 'plugin.xml must declare at least one author.';
    }
    if (trim((string) ($manifest->license ?? '')) !== 'GPLv3+') {
        $errors[] = 'plugin.xml license must be GPLv3+.';
    }
    foreach (['en', 'es'] as $language) {
        if (!isset($manifest->tags->{$language}->tag) || count($manifest->tags->{$language}->tag) < 1) {
            $errors[] = "plugin.xml must declare at least one {$language} tag.";
        }
    }
    if (!isset($manifest->screenshots->screenshot) || count($manifest->screenshots->screenshot) < 1) {
        $errors[] = 'plugin.xml must declare at least one screenshot.';
    }

    $versions = $manifest->versions->version ?? [];
    if (count($versions) !== 1) {
        $errors[] = 'plugin.xml must contain exactly one current version entry.';
    } else {
        $manifestVersion = trim((string) ($versions->num ?? ''));
        if ($version === null || $manifestVersion !== $version) {
            $errors[] = 'plugin.xml version must match PLUGIN_SECURESCAN_VERSION from setup.php.';
        }

        if ($version !== null) {
            $expectedUrl = 'https://github.com/monta990/securescan/releases/download/'
                . $version . '/securescan-' . $version . '.zip';
            if (trim((string) ($versions->download_url ?? '')) !== $expectedUrl) {
                $errors[] = 'plugin.xml download URL must be derived from PLUGIN_SECURESCAN_VERSION.';
            }
        }

        $compatibility = [];
        foreach ($versions->compatibility as $bound) {
            $compatibility[] = trim((string) $bound);
        }
        if (count($compatibility) !== 2 || in_array('', $compatibility, true)) {
            $errors[] = 'plugin.xml must declare both GLPI compatibility bounds.';
        }
        if ($minGlpi !== null && !in_array('~' . $minGlpi, $compatibility, true)) {
            $errors[] = 'plugin.xml minimum GLPI compatibility does not match setup.php.';
        }
        if ($maxGlpi !== null) {
            $maxMajor = explode('.', $maxGlpi)[0];
            if (!in_array('~' . $maxMajor . '.0.0', $compatibility, true)) {
                $errors[] = 'plugin.xml maximum GLPI major compatibility does not match setup.php.';
            }
        }
    }

    $languages = [];
    foreach ($manifest->langs->lang as $language) {
        $languages[] = trim((string) $language);
    }
    if ($languages === [] || count($languages) !== count(array_unique($languages))) {
        $errors[] = 'plugin.xml language declarations are empty or duplicated.';
    }
    foreach ($languages as $language) {
        foreach (['po', 'mo'] as $extension) {
            if (!is_file($root . '/locales/' . $language . '.' . $extension)) {
                $errors[] = "Declared locale {$language} is missing its .{$extension} catalog.";
            }
        }
    }
}

if (preg_match('/SecureScan(?: plugin)?\\s+v?\\d+\\.\\d+\\.\\d+/i', $readme) === 1) {
    $errors[] = 'README must not hardcode the current SecureScan release number.';
}
if (!str_contains($workflow, 'tools/run-cli-tests.sh') || str_contains($workflow, 'continue-on-error: true')) {
    $errors[] = 'CLI regression tests must remain mandatory in the CI workflow.';
}
if (!str_contains($runner, 'tests/validate-release.php')) {
    $errors[] = 'CLI runner must execute this release metadata validator.';
}
if (!str_contains($package, 'PLUGIN_SECURESCAN_VERSION') || !str_contains($package, 'securescan-$VERSION.zip')) {
    $errors[] = 'Package script must derive the installable archive name from setup.php.';
}
if (!str_contains($releaseWorkflow, 'PLUGIN_SECURESCAN_VERSION') || !str_contains($releaseWorkflow, 'GITHUB_REF_NAME')) {
    $errors[] = 'Release workflow must compare the published tag with the version read from setup.php.';
}

if ($errors !== []) {
    fwrite(STDERR, implode(PHP_EOL, array_map(static fn (string $error): string => 'ERROR: ' . $error, $errors)) . PHP_EOL);
    exit(1);
}

fwrite(STDOUT, "PASS: dynamic release metadata, catalog structure, compatibility, locale catalogs, CI and package contracts.\n");
