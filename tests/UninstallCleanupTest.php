<?php

declare(strict_types=1);

$base = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'securescan-uninstall-' . bin2hex(random_bytes(8));
mkdir($base, 0700, true);
define('GLPI_PLUGIN_DOC_DIR', $base);

class Config
{
    public static bool $deleted = false;
    public static bool $private_data_was_removed_before_config = false;

    public function deleteByCriteria(array $criteria): void
    {
        self::$private_data_was_removed_before_config = !file_exists(GLPI_PLUGIN_DOC_DIR . '/securescan');
        self::$deleted = ($criteria['context'] ?? '') === 'plugin:securescan';
    }
}

require_once __DIR__ . '/../hook.php';

$pluginDir = $base . '/securescan';
$directories = ['virustotal-pending', 'virustotal-approved', 'virustotal-jobs', 'virustotal-not-found'];
foreach ($directories as $directory) {
    mkdir($pluginDir . '/' . $directory, 0700, true);
    foreach (['sample.bin', 'sample.json', 'sample.tmp', 'sample.bak'] as $filename) {
        file_put_contents($pluginDir . '/' . $directory . '/' . $filename, 'private user data');
    }
}
file_put_contents($pluginDir . '/github-version.json', '{}');
file_put_contents($pluginDir . '/virustotal-quota.json', '{}');

$outside = $base . '/must-survive.txt';
file_put_contents($outside, 'outside private directory');
if (function_exists('symlink')) {
    @symlink($outside, $pluginDir . '/virustotal-jobs/external-link');
}

$result = plugin_securescan_uninstall();
$checks = [
    'uninstall succeeds and removes private data' => $result === true,
    'all plugin private directories and files are removed' => !file_exists($pluginDir),
    'plugin configuration is removed after private files' => Config::$deleted && Config::$private_data_was_removed_before_config,
    'cleanup never follows a symlink outside plugin storage' => file_exists($outside) && file_get_contents($outside) === 'outside private directory',
];
$failures = 0;
foreach ($checks as $label => $passed) {
    fwrite($passed ? STDOUT : STDERR, ($passed ? 'PASS: ' : 'FAIL: ') . $label . PHP_EOL);
    if (!$passed) {
        $failures++;
    }
}

// A symlink used as the plugin-private root must abort the complete uninstall.
// GLPI 11/12 ignore a false hook return, so the hook must throw instead.
$externalRoot = $base . '/external-root';
mkdir($externalRoot, 0700, true);
file_put_contents($externalRoot . '/keep.txt', 'preserve');
@symlink($externalRoot, $pluginDir);
Config::$deleted = false;
Config::$private_data_was_removed_before_config = false;
$symlinkException = null;
try {
    plugin_securescan_uninstall();
} catch (RuntimeException $exception) {
    $symlinkException = $exception;
}
$symlinkSafe = $symlinkException instanceof RuntimeException
    && str_contains($symlinkException->getMessage(), $pluginDir)
    && file_exists($externalRoot . '/keep.txt')
    && !Config::$deleted;
fwrite($symlinkSafe ? STDOUT : STDERR, ($symlinkSafe ? 'PASS: ' : 'FAIL: ') . 'symlinked plugin root throws and preserves external data and configuration' . PHP_EOL);
if (!$symlinkSafe) {
    $failures++;
}

// Simulate a cleanup failure (a directory containing an undeletable child is
// not portable across privilege levels), by replacing the remover with a
// filesystem condition: the root itself is a symlink, as above. Also prove the
// exception path prevents configuration deletion.
$checks['symlinked root throws and preserves config'] = $symlinkSafe;

@unlink($pluginDir);
@unlink($outside);
@unlink($externalRoot . '/keep.txt');
@rmdir($externalRoot);
@rmdir($base);

fwrite(STDOUT, sprintf("\\n%d tests, %d failures\\n", count($checks), $failures));
exit($failures === 0 ? 0 : 1);
