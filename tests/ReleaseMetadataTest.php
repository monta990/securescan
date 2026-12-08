<?php

declare(strict_types=1);

$root = dirname(__DIR__);
$setup = file_get_contents($root . '/setup.php');
$pluginXml = file_get_contents($root . '/plugin.xml');
$checks = [
    'release version is 2.0.1 in setup.php' => is_string($setup) && str_contains($setup, "PLUGIN_SECURESCAN_VERSION', '2.0.1'"),
    'release version is 2.0.1 in plugin.xml' => is_string($pluginXml) && preg_match('/<num>2\.0\.1<\/num>/', $pluginXml) === 1,
    'plugin.xml points to the 2.0.1 installable archive' => is_string($pluginXml) && str_contains($pluginXml, '/securescan-2.0.1.zip'),
    'all supported locale catalogs are declared' => is_string($pluginXml)
        && str_contains($pluginXml, '<lang>en_GB</lang>')
        && str_contains($pluginXml, '<lang>es_MX</lang>')
        && str_contains($pluginXml, '<lang>fr_FR</lang>')
        && str_contains($pluginXml, '<lang>pt_BR</lang>'),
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
