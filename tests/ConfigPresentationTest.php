<?php

declare(strict_types=1);

$root = dirname(__DIR__);
$template = file_get_contents($root . '/templates/config.html.twig');
$stylesheet = file_get_contents($root . '/public/css/securescan-config.css');
$setup = file_get_contents($root . '/setup.php');

if (!is_string($template) || !is_string($stylesheet) || !is_string($setup)) {
    fwrite(STDERR, "FAIL: configuration presentation sources must be readable\n");
    exit(1);
}

$checks = [
    'VirusTotal quota grid has no negative horizontal gutter' =>
        str_contains($template, 'class="row g-3 mx-0"'),
    'Quota fields stack on narrow screens and use two columns only on large screens' =>
        substr_count($template, 'class="col-12 col-lg-6"') === 4
        && !str_contains($template, 'class="col-md-6"'),
    'GLPI tab, Bootstrap row and column ancestors can shrink around SecureScan' =>
        str_contains($stylesheet, '.tab-content:has(.securescan-root)')
        && str_contains($stylesheet, '.tab-pane:has(.securescan-root)')
        && str_contains($stylesheet, '.row:has(.securescan-root)')
        && str_contains($stylesheet, '[class*="col-"]:has(.securescan-root)')
        && str_contains($stylesheet, 'min-width: 0 !important'),
    'The root card and form are bounded to the available tab width' =>
        str_contains($stylesheet, '.securescan-root')
        && str_contains($stylesheet, '.securescan-root form')
        && str_contains($stylesheet, 'max-width: 100%'),
    'Long text and flex content wrap without widening the page' =>
        str_contains($stylesheet, 'overflow-wrap: anywhere')
        && str_contains($stylesheet, 'white-space: normal')
        && str_contains($stylesheet, '.securescan-root .card-title > div'),
    'Configuration CSS cache key changes when the stylesheet content changes' =>
        str_contains($setup, 'hash_file(\'sha256\', $configStylesheet)')
        && str_contains($setup, "css/securescan-config.css?v=")
        && str_contains($setup, 'rawurlencode(substr($configStylesheetVersion, 0, 16))'),
];

$failures = [];
foreach ($checks as $description => $passed) {
    if (!$passed) {
        $failures[] = $description;
    }
}

if ($failures !== []) {
    foreach ($failures as $failure) {
        fwrite(STDERR, "FAIL: {$failure}\n");
    }
    exit(1);
}

fwrite(STDOUT, "PASS: SecureScan configuration stays within the viewport and reflows on narrow screens\n");
