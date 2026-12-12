<?php

declare(strict_types=1);

if (!function_exists('__')) {
    function __(string $message, $domain = null): string
    {
        return $message;
    }
}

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

// An inaccessible GLPI document directory must abort before configuration is deleted.
Config::$deleted = false;
chmod($base, 0000);
clearstatcache(true, $base);
if (!is_readable($base) || !is_executable($base)) {
    $documentDirectoryException = null;
    try {
        plugin_securescan_uninstall();
    } catch (RuntimeException $exception) {
        $documentDirectoryException = $exception;
    }

    $documentDirectorySafe = $documentDirectoryException instanceof RuntimeException
        && str_starts_with(
            $documentDirectoryException->getMessage(),
            'SecureScan uninstall aborted: plugin document storage is inaccessible: '
        )
        && str_contains($documentDirectoryException->getMessage(), $base)
        && !Config::$deleted;
    fwrite(
        $documentDirectorySafe ? STDOUT : STDERR,
        ($documentDirectorySafe ? 'PASS: ' : 'FAIL: ')
            . 'inaccessible GLPI document storage aborts uninstall and preserves configuration'
            . PHP_EOL
    );
    if (!$documentDirectorySafe) {
        $failures++;
    }
} else {
    fwrite(STDOUT, 'SKIP: inaccessible document-directory test requires an unprivileged filesystem user' . PHP_EOL);
}
chmod($base, 0700);
clearstatcache(true, $base);

// Verify that a failure in a nested file is reported with that exact file path.
// A read-only directory is readable for traversal but does not permit unlinking
// its child for the unprivileged user used by GitHub-hosted Linux runners.
$blockedDirectory = $pluginDir . '/virustotal-jobs/nested';
$blockedFile = $blockedDirectory . '/blocked.bin';
mkdir($blockedDirectory, 0700, true);
file_put_contents($blockedFile, 'must remain until cleanup is retried');
chmod($blockedDirectory, 0555);
if (!is_writable($blockedDirectory)) {
    Config::$deleted = false;
    $nestedException = null;
    try {
        plugin_securescan_uninstall();
    } catch (RuntimeException $exception) {
        $nestedException = $exception;
    }

    $nestedFailureSafe = $nestedException instanceof RuntimeException
        && str_starts_with(
            $nestedException->getMessage(),
            'SecureScan uninstall aborted: unable to remove plugin data at '
        )
        && str_contains($nestedException->getMessage(), $blockedFile)
        && file_exists($blockedFile)
        && !Config::$deleted;
    fwrite(
        $nestedFailureSafe ? STDOUT : STDERR,
        ($nestedFailureSafe ? 'PASS: ' : 'FAIL: ')
            . 'nested cleanup failure reports the exact blocked file path and preserves configuration'
            . PHP_EOL
    );
    if (!$nestedFailureSafe) {
        $failures++;
    }

    chmod($blockedDirectory, 0700);
    $cleanupFailureTree = null;
    if (!plugin_securescan_remove_path($pluginDir, $cleanupFailureTree)) {
        fwrite(STDERR, 'FAIL: unable to clean nested failure fixture: ' . ($cleanupFailureTree ?? $pluginDir) . PHP_EOL);
        $failures++;
    }
} else {
    // A privileged test process can bypass POSIX directory write permissions.
    // The deterministic permission-based failure case is exercised in CI's
    // unprivileged runner; do not report a false failure in privileged shells.
    fwrite(STDOUT, 'SKIP: nested unlink permission test requires an unprivileged filesystem user' . PHP_EOL);
    chmod($blockedDirectory, 0700);
    $cleanupFailureTree = null;
    if (!plugin_securescan_remove_path($pluginDir, $cleanupFailureTree)) {
        fwrite(STDERR, 'FAIL: unable to clean privileged failure fixture: ' . ($cleanupFailureTree ?? $pluginDir) . PHP_EOL);
        $failures++;
    }
}


// A failure to remove the now-empty storage root must also be displayable.
// Making its parent non-writable prevents rmdir() on unprivileged CI runners.
$storageDirFailureTested = false;
if (mkdir($pluginDir, 0700, true)) {
    chmod($base, 0555);
    clearstatcache(true, $base);
    if (!is_writable($base)) {
        Config::$deleted = false;
        $storageException = null;
        try {
            plugin_securescan_uninstall();
        } catch (RuntimeException $exception) {
            $storageException = $exception;
        }

        $storageDirFailureTested = $storageException instanceof RuntimeException
            && str_starts_with(
                $storageException->getMessage(),
                'SecureScan uninstall aborted: unable to remove plugin storage at '
            )
            && str_contains($storageException->getMessage(), $pluginDir)
            && is_dir($pluginDir)
            && !Config::$deleted;
        fwrite(
            $storageDirFailureTested ? STDOUT : STDERR,
            ($storageDirFailureTested ? 'PASS: ' : 'FAIL: ')
                . 'storage-root removal failure reports its path and preserves configuration'
                . PHP_EOL
        );
        if (!$storageDirFailureTested) {
            $failures++;
        }
    } else {
        fwrite(STDOUT, 'SKIP: storage-root removal test requires an unprivileged filesystem user' . PHP_EOL);
    }

    chmod($base, 0700);
    clearstatcache(true, $base);
    $storageCleanupFailure = null;
    if (!plugin_securescan_remove_path($pluginDir, $storageCleanupFailure)) {
        fwrite(STDERR, 'FAIL: unable to clean storage-root failure fixture: ' . ($storageCleanupFailure ?? $pluginDir) . PHP_EOL);
        $failures++;
    }
}

// A private directory that cannot be searched must be treated as a cleanup failure.
$inaccessiblePrivateDirectory = $pluginDir . '/virustotal-pending';
mkdir($inaccessiblePrivateDirectory, 0700, true);
file_put_contents($inaccessiblePrivateDirectory . '/private.txt', 'preserve until permissions are restored');
chmod($inaccessiblePrivateDirectory, 0000);
clearstatcache(true, $inaccessiblePrivateDirectory);
$inaccessiblePrivateSafe = null;
if (!is_readable($inaccessiblePrivateDirectory) || !is_executable($inaccessiblePrivateDirectory)) {
    Config::$deleted = false;
    $inaccessiblePrivateException = null;
    try {
        plugin_securescan_uninstall();
    } catch (RuntimeException $exception) {
        $inaccessiblePrivateException = $exception;
    }

    $inaccessiblePrivateSafe = $inaccessiblePrivateException instanceof RuntimeException
        && str_starts_with(
            $inaccessiblePrivateException->getMessage(),
            'SecureScan uninstall aborted: unable to remove plugin data at '
        )
        && str_contains($inaccessiblePrivateException->getMessage(), $inaccessiblePrivateDirectory)
        && is_dir($inaccessiblePrivateDirectory)
        && !Config::$deleted;
} else {
    fwrite(STDOUT, 'SKIP: inaccessible private-directory test requires an unprivileged filesystem user' . PHP_EOL);
}
chmod($inaccessiblePrivateDirectory, 0700);
clearstatcache(true, $inaccessiblePrivateDirectory);
if ($inaccessiblePrivateSafe === true
    && !file_exists($inaccessiblePrivateDirectory . '/private.txt')
) {
    $inaccessiblePrivateSafe = false;
}
if ($inaccessiblePrivateSafe !== null) {
    fwrite(
        $inaccessiblePrivateSafe ? STDOUT : STDERR,
        ($inaccessiblePrivateSafe ? 'PASS: ' : 'FAIL: ')
            . 'inaccessible private directory aborts cleanup and preserves configuration'
            . PHP_EOL
    );
    if (!$inaccessiblePrivateSafe) {
        $failures++;
    }
}
$inaccessibleCleanupPath = null;
if (!plugin_securescan_remove_path($pluginDir, $inaccessibleCleanupPath)) {
    fwrite(STDERR, 'FAIL: unable to clean inaccessible-directory fixture: ' . ($inaccessibleCleanupPath ?? $pluginDir) . PHP_EOL);
    $failures++;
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
    && str_starts_with(
        $symlinkException->getMessage(),
        'SecureScan uninstall aborted: plugin storage root is a symbolic link: '
    )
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

fwrite(STDOUT, sprintf("\n%d tests, %d failures\n", count($checks), $failures));
exit($failures === 0 ? 0 : 1);
