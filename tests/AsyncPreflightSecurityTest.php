<?php

declare(strict_types=1);

$root = dirname(__DIR__);
$javascript = file_get_contents($root . '/public/js/securescan-wait.js');
$controller = file_get_contents($root . '/src/Controller/VirusTotalScanController.php');
$setup = file_get_contents($root . '/setup.php');
$limiter = file_get_contents($root . '/src/VirusTotalRequestLimiter.php');
$virusTotal = file_get_contents($root . '/src/VirusTotal.php');
$twig = file_get_contents($root . '/templates/config.html.twig');
$configCss = file_get_contents($root . '/public/css/securescan-config.css');
$audit = file_get_contents($root . '/src/Audit.php');

$checks = [
    'preflight Start sends X-Glpi-Csrf-Token header' => is_string($javascript) && str_contains($javascript, "ajaxHeaders['X-Glpi-Csrf-Token'] = csrfToken"),
    'preflight keeps X-Requested-With for GLPI AJAX semantics' => is_string($javascript) && str_contains($javascript, "'X-Requested-With': 'XMLHttpRequest'"),
    'preflight reads token from form or GLPI csrf meta tag' => is_string($javascript) && str_contains($javascript, 'meta[name="glpi:csrf_token"]'),
    'state-mutating status endpoint is POST-only' => is_string($controller) && str_contains($controller, "methods: ['POST']") && str_contains($javascript, "method: 'POST'"),
    'status route does not remain GET-only' => is_string($controller) && !preg_match("/Route\('\/ajax\/Scan\/Status\/\{token\}'.*methods: \['GET'\]/", $controller),
    'preflight requires an authenticated GLPI session' => is_string($controller) && str_contains($controller, 'private function canUsePreflight(): bool') && str_contains($controller, 'return (int) \\Session::getLoginUserID() > 0;'),
    'pending jobs have a per-user cap' => is_string($controller) && str_contains($controller, 'MAX_PENDING_JOBS_PER_USER = 5') && str_contains($controller, 'countActiveJobsForUser'),
    'private-job cleanup runs only for selected VirusTotal engine' => is_string($setup) && strpos($setup, 'if ($selectedEngine === EngineSelector::VIRUSTOTAL)') < strpos($setup, 'cleanupExpiredJobsOnRequest()'),
    'limiter applies both global and per-user quotas' => is_string($limiter) && str_contains($limiter, '$userMinuteRequests') && str_contains($limiter, '$userDailyRequests'),
    'VirusTotal caches unknown hashes by API key and hash' => is_string($virusTotal) && str_contains($virusTotal, 'readNotFoundScan($sha256, $apiKey)') && str_contains($virusTotal, 'storeNotFoundScan($result, $apiKey)'),
    'local limiter failures are handled as controlled retry conditions' => is_string($virusTotal) && str_contains($virusTotal, "'local_limiter_write_failed'"),
    'configuration has no inline style block' => is_string($twig) && !str_contains($twig, '<style>'),
    'configuration stylesheet is scoped to SecureScan' => is_string($configCss) && str_contains($configCss, '.securescan-root'),
    'audit log does not persist staged basename' => is_string($audit) && str_contains($audit, "'temporary'      => null") && str_contains($audit, 'staged_name_fingerprint'),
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
