<?php

declare(strict_types=1);

$root = dirname(__DIR__);
$setup = file_get_contents($root . '/setup.php');
$pluginXml = @simplexml_load_file($root . '/plugin.xml', SimpleXMLElement::class, LIBXML_NONET);
$packageScript = file_get_contents($root . '/scripts/package.sh');
$readme = file_get_contents($root . '/README.md');

$version = null;
if (is_string($setup)
    && preg_match("/define\\('PLUGIN_SECURESCAN_VERSION',\\s*'([0-9]+\\.[0-9]+\\.[0-9]+)'\\)/", $setup, $matches) === 1
) {
    $version = $matches[1];
}

$xmlVersion = $pluginXml !== false
    ? trim((string) ($pluginXml->versions->version->num ?? ''))
    : '';
$downloadUrl = $pluginXml !== false
    ? trim((string) ($pluginXml->versions->version->download_url ?? ''))
    : '';
$expectedDownloadUrl = is_string($version)
    ? 'https://github.com/monta990/securescan/releases/download/' . $version . '/securescan-' . $version . '.zip'
    : '';

$localesDeclared = [];
if ($pluginXml !== false && isset($pluginXml->langs->lang)) {
    foreach ($pluginXml->langs->lang as $locale) {
        $localesDeclared[] = trim((string) $locale);
    }
}
$localesExist = $localesDeclared !== [];
foreach ($localesDeclared as $locale) {
    $localesExist = $localesExist
        && is_file($root . '/locales/' . $locale . '.po')
        && is_file($root . '/locales/' . $locale . '.mo');
}

$checks = [
    'setup.php exposes a valid semantic plugin version' => is_string($version),
    'plugin.xml current version is derived from setup.php' => is_string($version) && $xmlVersion === $version,
    'plugin.xml download URL uses the version derived from setup.php' => is_string($version) && $downloadUrl === $expectedDownloadUrl,
    'package script derives its archive version from setup.php' => is_string($packageScript)
        && str_contains($packageScript, 'PLUGIN_SECURESCAN_VERSION')
        && str_contains($packageScript, 'securescan-$VERSION.zip'),
    'README does not publish a hardcoded plugin release number' => is_string($readme)
        && preg_match('/SecureScan(?: plugin)?\\s+v?\\d+\\.\\d+\\.\\d+/i', $readme) !== 1,
    'all locale catalogs declared in plugin.xml exist as source and compiled files' => $localesExist,
    'duplicated unused VirusTotal test controller is removed' => !is_file($root . '/src/Controller/VirusTotalTestController.php'),
];

$failures = 0;
foreach ($checks as $label => $passed) {
    fwrite($passed ? STDOUT : STDERR, ($passed ? 'PASS: ' : 'FAIL: ') . $label . PHP_EOL);
    if (!$passed) {
        $failures++;
    }
}

fwrite(STDOUT, sprintf("\n%d tests, %d failures\n", count($checks), $failures));
exit($failures === 0 ? 0 : 1);
