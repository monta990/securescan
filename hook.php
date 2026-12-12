<?php

/**
 * SecureScan
 * Copyright (C) 2026 Edwin Elias Alvarez
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 */

use Glpi\Cache\CacheManager;
use Glpi\Exception\Http\HttpException;

function plugin_securescan_install(): bool
{
    $current = \Config::getConfigurationValues('plugin:securescan');

    // Remove the obsolete pre-1.0.1 executable-list setting during both install
    // and upgrade. It is no longer read by SecureScan and must not linger.
    try {
        $legacyConfig = new \Config();
        $legacyConfig->deleteByCriteria([
            'context' => 'plugin:securescan',
            'name'    => 'securescan_allowed_executables',
        ]);
    } catch (\Throwable $e) {
        // Cleanup is best-effort; a legacy row must never make plugin upgrades fail.
        \Toolbox::logDebug($e);
    }

    $defaults = [
        'securescan_enabled' => 0,
        'securescan_command' => 'clamdscan --no-summary {file}',
        'securescan_tested_hash' => '',
        'securescan_timeout' => 30,
        'securescan_auto_update_check' => 0,
        'securescan_virustotal_enabled' => 0,
        'securescan_virustotal_auto_upload' => 0,
        'securescan_virustotal_api_key' => '',
        'securescan_virustotal_tested_hash' => '',
        'securescan_virustotal_global_per_minute' => 4,
        'securescan_virustotal_global_per_day' => 500,
        'securescan_virustotal_user_per_minute' => 3,
        'securescan_virustotal_user_per_day' => 100,
    ];

    $values = [];
    foreach ($defaults as $key => $value) {
        if (!array_key_exists($key, $current)) {
            $values[$key] = $value;
        }
    }

    if ($values !== []) {
        try {
            \Config::setConfigurationValues('plugin:securescan', $values);
        } catch (\Throwable $e) {
            \Toolbox::logDebug($e);
            return false;
        }
    }

    /*
     * Do not reset the cache immediately during the install/update request.
     * GLPI's compiled Symfony container can still be required by the current
     * request. Resetting it here makes that request try to load a generated
     * PHP file that has just been deleted.
     *
     * Defer the reset until PHP is terminating, after GLPI has finished
     * generating the installation response. This keeps the native cache
     * manager while avoiding a cache-reset race inside the same request.
     */
    register_shutdown_function(static function (): void {
        $cacheManager = new CacheManager();

        $cacheManager->resetAllCaches();
    });

    return true;
}

function plugin_securescan_remove_path(string $path, ?string &$failedPath = null): bool
{
    // Never follow symbolic links outside the plugin-private storage tree.
    if (is_link($path)) {
        if (@unlink($path) || (!file_exists($path) && !is_link($path))) {
            return true;
        }
        $failedPath = $path;
        return false;
    }

    if (is_dir($path)) {
        $entries = @scandir($path);
        if (!is_array($entries)) {
            $failedPath = $path;
            return false;
        }

        foreach ($entries as $entry) {
            if ($entry === '.' || $entry === '..') {
                continue;
            }

            $childPath = $path . DIRECTORY_SEPARATOR . $entry;
            if (!plugin_securescan_remove_path($childPath, $failedPath)) {
                return false;
            }
        }

        if (@rmdir($path) || !plugin_securescan_is_directory($path)) {
            return true;
        }

        $failedPath = $path;
        return false;
    }

    if (file_exists($path)) {
        if (@unlink($path) || !file_exists($path)) {
            return true;
        }

        $failedPath = $path;
        return false;
    }

    return true;
}

function plugin_securescan_is_directory(string $path): bool
{
    // Keep the post-rmdir filesystem check independent from PHPStan's flow
    // narrowing of the earlier is_dir() branch.
    return is_dir($path);
}

/**
 * Throw an uninstall error that GLPI can display to the administrator.
 *
 * Keep the RuntimeException fallback for the standalone CLI regression suite,
 * where GLPI classes are intentionally not bootstrapped.
 */
function plugin_securescan_throw_uninstall_exception(string $message): never
{
    if (class_exists(HttpException::class)) {
        $exception = new HttpException(500, $message);
        $exception->setMessageToDisplay($message);
        throw $exception;
    }

    throw new \RuntimeException($message);
}

/**
 * Abort GLPI's uninstall operation if private data cannot be completely removed.
 *
 * GLPI 11 and 12 call this hook but ignore its return value before marking the
 * plugin NOTINSTALLED. Throwing interrupts the core uninstall sequence before
 * that state transition.
 *
 * @throws \Glpi\Exception\Http\HttpException When private-file cleanup fails.
 */
function plugin_securescan_uninstall(): bool
{
    $cacheDirectory = rtrim(GLPI_PLUGIN_DOC_DIR, '/\\') . '/securescan';

    // Check the root before joining or traversing child paths. Otherwise a
    // malicious/replaced root symlink could make child cleanup touch external data.
    if (is_link($cacheDirectory)) {
        plugin_securescan_throw_uninstall_exception(
            sprintf(__('SecureScan uninstall aborted: plugin storage root is a symbolic link: %s', 'securescan'), $cacheDirectory)
        );
    }

    $paths = [
        $cacheDirectory . '/github-version.json',
        $cacheDirectory . '/virustotal-quota.json',
        $cacheDirectory . '/virustotal-pending',
        $cacheDirectory . '/virustotal-approved',
        $cacheDirectory . '/virustotal-jobs',
        $cacheDirectory . '/virustotal-not-found',
    ];

    // Configuration (including the encrypted VirusTotal API key) must remain
    // intact unless every private file and the storage directory are removed.
    foreach ($paths as $path) {
        $failedPath = null;
        if (!plugin_securescan_remove_path($path, $failedPath)) {
            plugin_securescan_throw_uninstall_exception(
                sprintf(
                    __('SecureScan uninstall aborted: unable to remove plugin data at %s', 'securescan'),
                    $failedPath ?? $path
                )
            );
        }
    }

    $failedPath = null;
    if (!plugin_securescan_remove_path($cacheDirectory, $failedPath)) {
        plugin_securescan_throw_uninstall_exception(
            sprintf(
                __('SecureScan uninstall aborted: unable to remove plugin storage at %s', 'securescan'),
                $failedPath ?? $cacheDirectory
            )
        );
    }

    $config = new \Config();
    $config->deleteByCriteria([
        'context' => 'plugin:securescan',
    ]);

    return true;
}
