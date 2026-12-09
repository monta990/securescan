<?php

declare(strict_types=1);

$root = dirname(__DIR__);
$template = file_get_contents($root . '/templates/config.html.twig');
$stylesheet = file_get_contents($root . '/public/css/securescan-config.css');

if (!is_string($template) || !is_string($stylesheet)) {
    fwrite(STDERR, "FAIL: configuration presentation sources must be readable\n");
    exit(1);
}

$checks = [
    'VirusTotal quota grid has no negative horizontal gutter' =>
        str_contains($template, 'class="row g-3 mx-0"'),
    'Quota fields stack on narrow screens and use two columns only on large screens' =>
        substr_count($template, 'class="col-12 col-lg-6"') === 4
        && !str_contains($template, 'class="col-md-6"'),
    'Configuration containers are bounded to the available width' =>
        str_contains($stylesheet, 'max-width: 100%')
        && str_contains($stylesheet, 'min-width: 0'),
    'Long configuration text can wrap instead of widening the page' =>
        str_contains($stylesheet, 'overflow-wrap: anywhere'),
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
