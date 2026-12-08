<?php

/**
 * PHPStan bootstrap for SecureScan's GLPI-aware quality checks.
 *
 * Load plugin version constants from setup.php and provide the GLPI runtime
 * path constant normally defined by GLPI's front controller.
 */
if (!defined('GLPI_PLUGIN_DOC_DIR')) {
    define('GLPI_PLUGIN_DOC_DIR', sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'glpi-plugin-doc');
}

require_once dirname(__DIR__) . '/setup.php';
