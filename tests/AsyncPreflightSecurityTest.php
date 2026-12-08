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

$ordered = static function (string $source, string $before, string $after, int $offset = 0): bool {
    $beforePosition = strpos($source, $before, $offset);
    $afterPosition = strpos($source, $after, $offset);
    return $beforePosition !== false && $afterPosition !== false && $beforePosition < $afterPosition;
};

$statusRouteIsPostOnly = is_string($controller)
    && str_contains($controller, "#[Route('/ajax/Scan/Status/{token}', name: 'securescan_scan_status', methods: ['POST'])]");
$statusEndpoint = 'endpoint(`/ajax/Scan/Status/${encodeURIComponent(pollingToken)}`)';
$statusEndpointOffset = is_string($javascript) ? strpos($javascript, $statusEndpoint) : false;
$statusRequestStart = $statusEndpointOffset === false
    ? false
    : strrpos(substr($javascript, 0, $statusEndpointOffset), 'fetchJson(');
$statusRequestEnd = $statusEndpointOffset === false
    ? false
    : strpos($javascript, '}, state.abort.signal);', $statusEndpointOffset);
$statusPollingRequestIsPost = $statusRequestStart !== false
    && $statusRequestEnd !== false
    && str_contains(substr($javascript, $statusRequestStart, $statusRequestEnd - $statusRequestStart), "method: 'POST'");

$cachedStart = strpos($controller, '$cachedResult = VirusTotal::getCachedScan($file, $submitUnknown);');
$cachedEnd = $cachedStart === false ? false : strpos($controller, '// Reserve capacity before any possible VirusTotal submission.', $cachedStart);
$cachedBranch = $cachedStart !== false && $cachedEnd !== false ? substr($controller, $cachedStart, $cachedEnd - $cachedStart) : '';
$cachedRejectionHandled = str_contains($cachedBranch, "Audit::record('document_preflight'")
    && str_contains($cachedBranch, '@unlink($file)')
    && str_contains($cachedBranch, "'scan_verdict' => \$cachedStatus");
$writeJobStart = is_string($controller) ? strpos($controller, 'private static function writeJob(') : false;
$writeJobEnd = $writeJobStart === false ? false : strpos($controller, 'private static function restoreStagedFile(', $writeJobStart);
$writeJobSource = $writeJobStart !== false && $writeJobEnd !== false
    ? substr($controller, $writeJobStart, $writeJobEnd - $writeJobStart)
    : '';
$writeJobLockStart = strpos($writeJobSource, 'flock($lock, LOCK_EX)');
$writeJobBackup = strpos($writeJobSource, '@rename($path, $backup)');
$writeJobPublish = strpos($writeJobSource, '@rename($temporary, $path)');
$writeJobRollback = strpos($writeJobSource, '@rename($backup, $path)');
$writeJobUnlock = strpos($writeJobSource, 'flock($lock, LOCK_UN)');
$writeJobLockCoversReplacement = $writeJobLockStart !== false
    && $writeJobBackup !== false
    && $writeJobPublish !== false
    && $writeJobRollback !== false
    && $writeJobUnlock !== false
    && $writeJobLockStart < $writeJobBackup
    && $writeJobBackup < $writeJobPublish
    && $writeJobPublish < $writeJobRollback
    && $writeJobRollback < $writeJobUnlock;



$createJobStart = is_string($controller) ? strpos($controller, 'private static function createJob(') : false;
$createJobEnd = $createJobStart === false ? false : strpos($controller, 'private static function hasPendingJobSlotReservation(', $createJobStart);
$createJobSource = $createJobStart !== false && $createJobEnd !== false
    ? substr($controller, $createJobStart, $createJobEnd - $createJobStart)
    : '';
$reservationCheckPosition = strpos($createJobSource, "if (\$reservationToken !== '' && !self::hasPendingJobSlotReservation");
$internalDedupPosition = strpos($createJobSource, "if (\$reservationToken === '')");
$browserTokenIsolation = $reservationCheckPosition !== false
    && $internalDedupPosition !== false
    && $reservationCheckPosition < $internalDedupPosition
    && str_contains($createJobSource, 'return $existingToken;');

$checks = [
    'preflight Start sends X-Glpi-Csrf-Token header' => is_string($javascript) && str_contains($javascript, "ajaxHeaders['X-Glpi-Csrf-Token'] = csrfToken"),
    'preflight keeps X-Requested-With for GLPI AJAX semantics' => is_string($javascript) && str_contains($javascript, "'X-Requested-With': 'XMLHttpRequest'"),
    'preflight reads token from form or GLPI csrf meta tag' => is_string($javascript) && str_contains($javascript, 'meta[name="glpi:csrf_token"]'),
    'status route is exactly POST-only and browser polling uses POST on that route' => $statusRouteIsPostOnly && $statusPollingRequestIsPost,
    'preflight requires an authenticated GLPI session' => is_string($controller) && str_contains($controller, 'private function canUsePreflight(): bool') && str_contains($controller, 'return (int) \\Session::getLoginUserID() > 0;'),
    'pending jobs have a per-user cap and idle reclamation' => is_string($controller) && str_contains($controller, 'MAX_PENDING_JOBS_PER_USER = 5') && str_contains($controller, 'JOB_IDLE_TTL = 1800') && str_contains($controller, 'cleanupAbandonedJobsForUser'),
    'browser reservations are validated before internal-only job deduplication' => $browserTokenIsolation,
    'pending-job admission counts metadata without hashing quarantine files under the lock' => is_string($controller) && str_contains($controller, '$count++;') && !str_contains(substr($controller, strpos($controller, 'private static function countActiveJobsForUser('), strpos($controller, 'private static function resolveJobFile(') - strpos($controller, 'private static function countActiveJobsForUser(')), 'hash_file('),
    'completed analyses do not consume pending slots' => is_string($controller) && str_contains($controller, 'completed_result') && str_contains($controller, 'completedStatus'),
    'private-job cleanup runs independently of selected engine' => is_string($setup) && strpos($setup, 'cleanupExpiredJobsOnRequest()') < strpos($setup, 'if ($selectedEngine === EngineSelector::VIRUSTOTAL)'),
    'plugin declares CSP compatibility after adapting its runtime assets' => is_string($setup) && str_contains($setup, "'csp_compliant' => true"),
    'shared server uploads require explicit Document and target-item authorization' => is_string($controller) && str_contains($controller, 'canUseServerUpload') && str_contains($controller, 'haveRight(\\Document::$rightname, CREATE)') && str_contains($controller, '$item->can($itemsId, UPDATE)'),
    'shared upload authorization runs before resolving the staged file' => is_string($controller) && $ordered($controller, 'canUseServerUpload($request)', 'resolveStagedFile($source, $filename)'),
    'cached VirusTotal verdicts bypass pending-slot reservation' => is_string($controller) && str_contains($controller, 'VirusTotal::getCachedScan($file, $submitUnknown)') && str_contains($virusTotal, 'public static function getCachedScan('),
    'cached infected and suspicious verdicts retain audit and staged-file rejection handling' => $cachedRejectionHandled,
    'pending capacity is reserved before VirusTotal is contacted' => is_string($controller) && $ordered($controller, 'reservePendingJobSlot($userId, $sha256, $filename, $source)', 'VirusTotal::scanFile($file, $submitUnknown)'),
    'writeJob holds the shared jobs lock across metadata replacement' => $writeJobLockCoversReplacement,
    'pending-job cancellation is authenticated and POST-only' => is_string($controller) && str_contains($controller, "#[Route('/ajax/Scan/Cancel/{token}', name: 'securescan_scan_cancel', methods: ['POST'])]") && str_contains($controller, 'deleteJobForUser($token, (int) \\Session::getLoginUserID())'),
    'browser cancellation requests server-side cleanup for tracked jobs' => is_string($javascript) && str_contains($javascript, '/ajax/Scan/Cancel/') && str_contains($javascript, 'keepalive: true') && str_contains($javascript, 'pendingTokens'),
    'CSP configuration template avoids inline scripts and handlers' => is_string($twig) && !preg_match('/<script\\b|\\son[a-z]+\\s*=/i', $twig),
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
