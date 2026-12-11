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

use Glpi\Plugin\Hooks;
use GlpiPlugin\Securescan\Config as SecureScanConfig;
use GlpiPlugin\Securescan\Controller\VirusTotalScanController;
use GlpiPlugin\Securescan\EngineSelector;

use function Safe\define;

define('PLUGIN_SECURESCAN_VERSION', '2.0.2');
define('PLUGIN_SECURESCAN_MIN_GLPI_VERSION', '11.0.7');
define('PLUGIN_SECURESCAN_MAX_GLPI_VERSION', '12.99.99');
define('PLUGIN_SECURESCAN_MIN_PHP_VERSION', '8.2.0');

function plugin_init_securescan(): void
{
    global $PLUGIN_HOOKS;

    // Expire abandoned quarantine files regardless of the active engine.
    // This is private local housekeeping and does not require VirusTotal to be enabled.
    if (Session::getLoginUserID()) {
        VirusTotalScanController::cleanupExpiredJobsOnRequest();
        $secureScanConfig = SecureScanConfig::getConfig();
        $selectedEngine = EngineSelector::resolve($secureScanConfig);
        if ($selectedEngine === EngineSelector::VIRUSTOTAL) {
            $PLUGIN_HOOKS[Hooks::ADD_JAVASCRIPT]['securescan'][] = 'js/securescan-wait.js?v=' . PLUGIN_SECURESCAN_VERSION;
            $PLUGIN_HOOKS[Hooks::ADD_CSS]['securescan'][] = 'css/securescan-wait.css';
        }
        if (Session::haveRight(\Config::$rightname, UPDATE)) {
            $configStylesheet = __DIR__ . '/public/css/securescan-config.css';
            $configStylesheetVersion = is_file($configStylesheet)
                ? (hash_file('sha256', $configStylesheet) ?: PLUGIN_SECURESCAN_VERSION)
                : PLUGIN_SECURESCAN_VERSION;
            $PLUGIN_HOOKS[Hooks::ADD_CSS]['securescan'][] = 'css/securescan-config.css?v=' . rawurlencode(substr($configStylesheetVersion, 0, 16));
        }
    }

    // Let GLPI encrypt the VirusTotal API key with its instance security key.
    (new \Glpi\Plugin\HookManager('securescan'))->registerSecureConfigs([
        'securescan_virustotal_api_key',
    ]);

    $PLUGIN_HOOKS[Hooks::PRE_ITEM_ADD]['securescan'] = [
        \Document::class => [
            \GlpiPlugin\Securescan\Antivirus::class,
            'preDocumentAdd',
        ],
    ];

    $PLUGIN_HOOKS[Hooks::PRE_ITEM_UPDATE]['securescan'] = [
        \Document::class => [
            \GlpiPlugin\Securescan\Antivirus::class,
            'preDocumentUpdate',
        ],
    ];

    $PLUGIN_HOOKS[Hooks::ITEM_ADD]['securescan'] = [
        \Document::class => [
            \GlpiPlugin\Securescan\Antivirus::class,
            'postDocumentAdd',
        ],
    ];

    $PLUGIN_HOOKS[Hooks::ITEM_UPDATE]['securescan'] = [
        \Document::class => [
            \GlpiPlugin\Securescan\Antivirus::class,
            'postDocumentUpdate',
        ],
    ];

    // Native GLPI configuration tab. The class extends \Config intentionally;
    // it does not override getTable() and therefore never creates a plugin table.
    \Plugin::registerClass(SecureScanConfig::class, [
        'addtabon' => [\Config::class],
    ]);

    // Standard configuration gear from Setup > Plugins.
    if (\Session::haveRight(\Config::$rightname, UPDATE)) {
        $PLUGIN_HOOKS[Hooks::CONFIG_PAGE]['securescan'] = '../../front/config.form.php?forcetab=GlpiPlugin\\Securescan\\Config$1';
    }
}

function plugin_version_securescan(): array
{
    return [
        'name'         => 'SecureScan',
        'version'      => PLUGIN_SECURESCAN_VERSION,
        'author'       => 'Edwin Elias Alvarez',
        'license'      => 'GPLv3+',
        'csp_compliant' => true,
        'homepage'     => 'https://github.com/monta990/securescan',
        'requirements' => [
            'glpi' => [
                'min' => PLUGIN_SECURESCAN_MIN_GLPI_VERSION,
                'max' => PLUGIN_SECURESCAN_MAX_GLPI_VERSION,
            ],
            'php' => [
                'min' => PLUGIN_SECURESCAN_MIN_PHP_VERSION,
            ],
        ],
    ];
}

function plugin_securescan_check_prerequisites(): bool
{
    return true;
}

function plugin_securescan_check_config(bool $verbose = false): bool
{
    return true;
}
