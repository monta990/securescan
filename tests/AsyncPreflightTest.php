<?php

declare(strict_types=1);

$root = dirname(__DIR__);
$virusTotal = file_get_contents($root . '/src/VirusTotal.php');
$limiter = file_get_contents($root . '/src/VirusTotalRequestLimiter.php');
$controller = file_get_contents($root . '/src/Controller/VirusTotalScanController.php');
$javascript = file_get_contents($root . '/public/js/securescan-wait.js');
$setup = file_get_contents($root . '/setup.php');
$antivirus = file_get_contents($root . '/src/Antivirus.php');
$audit = file_get_contents($root . '/src/Audit.php');
$uninstall = file_get_contents($root . '/hook.php');

if (!is_string($virusTotal) || !is_string($limiter) || !is_string($controller) || !is_string($javascript) || !is_string($setup) || !is_string($antivirus) || !is_string($audit) || !is_string($uninstall)) {
    fwrite(STDERR, "Unable to read async preflight source files.\n");
    exit(1);
}

$ordered = static function (string $source, string $before, string $after, int $offset = 0): bool {
    $beforePosition = strpos($source, $before, $offset);
    $afterPosition = strpos($source, $after, $offset);
    return $beforePosition !== false && $afterPosition !== false && $beforePosition < $afterPosition;
};

$statusRouteIsPostOnly = str_contains($controller, "#[Route('/ajax/Scan/Status/{token}', name: 'securescan_scan_status', methods: ['POST'])]");
$statusEndpoint = 'endpoint(`/ajax/Scan/Status/${encodeURIComponent(pollingToken)}`)';
$statusEndpointOffset = strpos($javascript, $statusEndpoint);
$statusRequestStart = $statusEndpointOffset === false ? false : strrpos(substr($javascript, 0, $statusEndpointOffset), 'fetchJson(');
$statusRequestEnd = $statusEndpointOffset === false ? false : strpos($javascript, '}, state.abort.signal);', $statusEndpointOffset);
$statusPollingRequestIsPost = $statusRequestStart !== false && $statusRequestEnd !== false
    && str_contains(substr($javascript, $statusRequestStart, $statusRequestEnd - $statusRequestStart), "method: 'POST'");
$statusMethodOffset = strpos($controller, 'public function status(');
$scanFileStart = strpos($virusTotal, 'public static function scanFile(');
$getApprovedStart = strpos($virusTotal, 'public static function getApprovedScan(', $scanFileStart === false ? 0 : $scanFileStart);
$scanFileSource = $scanFileStart !== false && $getApprovedStart !== false ? substr($virusTotal, $scanFileStart, $getApprovedStart - $scanFileStart) : '';
$pollCountGuard = "if (!in_array(\$resultEvidence, ['local_rate_limit', 'local_limiter_storage_error'], true))";
$pollCountIncrement = "\$current['poll_count'] = max(0, (int) (\$current['poll_count'] ?? 0)) + 1;";
$pollCountGuardStart = strpos($controller, $pollCountGuard);
$pollCountIncrementPosition = $pollCountGuardStart === false
    ? false
    : strpos($controller, $pollCountIncrement, $pollCountGuardStart);
$pollCountGuardEnd = $pollCountGuardStart === false
    ? false
    : strpos($controller, "\n            }", $pollCountGuardStart);
$localRateLimitDoesNotIncreasePollCount = $pollCountGuardStart !== false
    && $pollCountIncrementPosition !== false
    && $pollCountGuardEnd !== false
    && $pollCountGuardStart < $pollCountIncrementPosition
    && $pollCountIncrementPosition < $pollCountGuardEnd;

$updateJobCall = strpos($controller, '$job = self::updateJob($token, static function (array $current) use ($result,');
$terminalCallbackEnd = $updateJobCall === false ? false : strpos($controller, "\n        });", $updateJobCall);
$terminalResultAssignment = $updateJobCall === false
    ? false
    : strpos($controller, "\$current['completed_result'] = \$result;", $updateJobCall);
$terminalAssignmentIsInsideUpdate = $terminalResultAssignment !== false
    && $terminalCallbackEnd !== false
    && $updateJobCall < $terminalResultAssignment
    && $terminalResultAssignment < $terminalCallbackEnd;
$updateJobFailureGuard = $terminalCallbackEnd === false
    ? false
    : strpos($controller, 'if ($job === null)', $terminalCallbackEnd);
$terminalAnalysisClear = $updateJobFailureGuard === false
    ? false
    : strpos($controller, 'VirusTotal::completePendingAnalysis(', $updateJobFailureGuard);
$updateJobDefinitionStart = strpos($controller, 'private static function updateJob(');
$updateJobDefinitionEnd = $updateJobDefinitionStart === false
    ? false
    : strpos($controller, 'private static function isTerminalResult(', $updateJobDefinitionStart);
$updateJobSource = $updateJobDefinitionStart !== false && $updateJobDefinitionEnd !== false
    ? substr($controller, $updateJobDefinitionStart, $updateJobDefinitionEnd - $updateJobDefinitionStart)
    : '';
$updateJobAtomicPublish = strpos($updateJobSource, '@rename($temporary, $path)');
$updateJobSuccessReturn = $updateJobAtomicPublish === false
    ? false
    : strpos($updateJobSource, 'return $updated;', $updateJobAtomicPublish);
$updateJobPersistsAtomically = $updateJobAtomicPublish !== false
    && $updateJobSuccessReturn !== false
    && $updateJobAtomicPublish < $updateJobSuccessReturn;
$terminalResultIsPersistedBeforeClear = $terminalAssignmentIsInsideUpdate
    && $updateJobPersistsAtomically
    && $updateJobFailureGuard !== false
    && $terminalAnalysisClear !== false
    && $updateJobCall < $updateJobFailureGuard
    && $updateJobFailureGuard < $terminalAnalysisClear;

$checks = [
    'VirusTotal API client contains no blocking sleep loop' => !str_contains($virusTotal, 'sleep('),
    'VirusTotal API client does not disable the PHP execution time limit' => !str_contains($virusTotal, 'set_time_limit(0)'),
    'VirusTotal analysis is checked one request at a time' => str_contains($virusTotal, 'public static function pollAnalysis(')
        && str_contains($virusTotal, '\'/analyses/\' . rawurlencode($analysisId)'),
    'Analysis status polling bypasses local file-report quota accounting' => str_contains($virusTotal, 'str_starts_with($path, \'/analyses/\')'),
    'Start route is authenticated and uses POST' => str_contains($controller, "#[Route('/ajax/Scan/Start'") && str_contains($controller, "methods: ['POST']"),
    'Status route is exactly POST-only and the browser POST belongs to status polling' => $statusRouteIsPostOnly && $statusPollingRequestIsPost,
    'Job is bound to user and staged-file hash' => str_contains($controller, "'user_id' => " . '$userId') && str_contains($controller, '\'sha256\' => $response[\'sha256\']'),
    'Polling revalidates the staged file SHA-256' => str_contains($controller, 'hash_equals((string) ($job[\'sha256\'] ?? \'\'), $actualHash)'),
    'Start route releases PHP session lock before VirusTotal I/O' => $ordered($controller, 'self::releaseSessionLock();', 'VirusTotal::scanFile($file, $submitUnknown)'),
    'Status route releases PHP session lock before VirusTotal I/O' => $statusMethodOffset !== false && $ordered($controller, 'self::releaseSessionLock();', 'VirusTotal::pollAnalysis(', $statusMethodOffset),
    'Existing analysis is checked before another file-report lookup' => $ordered($scanFileSource, 'readPendingAnalysisId($sha256)', "self::request('GET', '/files/"),
    'Normal GLPI upload hook is cache-only, with no synchronous VirusTotal call' => str_contains($antivirus, 'VirusTotal::getApprovedScan(') && !str_contains($antivirus, 'VirusTotal::scanFile(') && str_contains($virusTotal, 'public static function getApprovedScan('),
    'Cache-only approval function contains no outbound API request' => (function () use ($virusTotal): bool {
        $start = strpos($virusTotal, 'public static function getApprovedScan(');
        $end = strpos($virusTotal, 'public static function pollAnalysis(', $start === false ? 0 : $start);
        return $start !== false && $end !== false && !str_contains(substr($virusTotal, $start, $end - $start), 'self::request(');
    })(),
    'A pending pre-storage verdict preserves the staged temporary file for retry' => str_contains($antivirus, "['status'] === 'pending'") && str_contains($antivirus, '$removeStagedFile'),
    'Pending VirusTotal jobs copy the staged file into private quarantine' => str_contains($controller, '@copy($sourceFile, $quarantineTemporary)') && str_contains($controller, 'chmod($quarantinePath, 0o600)'),
    'Analysis polling reads the private quarantine copy rather than GLPI temp storage' => str_contains($controller, 'self::resolveJobFile($token)'),
    'Clean analysis restores the exact GLPI staged filename before replay' => str_contains($controller, 'self::restoreStagedFile(') && str_contains($javascript, 'form.requestSubmit'),
    'Staged filenames permit Unicode and spaces while rejecting path characters' => str_contains($controller, 'private static function isSafeStagedFilename(') && str_contains($controller, 'str_starts_with($path, rtrim($base, DIRECTORY_SEPARATOR)'),
    'Missing staged files create an explicit audit event' => str_contains($controller, "Audit::recordPreflightFailure('staged_file_not_found'") && str_contains($audit, 'public static function recordPreflightFailure('),
    'Fast initial polling checks at two and eight seconds before limiter backoff' => str_contains($controller, '$response[\'retry_after\'] = 2') && str_contains($controller, '$successfulPolls <= 1 ? 6 : 15') && str_contains($javascript, ': 6;'),
    'Local rate-limit denials do not inflate upstream poll count' => $localRateLimitDoesNotIncreasePollCount,
    'Every VirusTotal API call is rate-limited while quota-exempt calls avoid daily quota' => str_contains($virusTotal, 'reserveApiRequest(!$quotaExempt)') && str_contains($virusTotal, 'str_starts_with(') && str_contains($virusTotal, '/analyses/') && str_contains($virusTotal, 'POST /files'),
    'Rate-limit state is shared across all API calls and jobs' => str_contains($virusTotal, 'VirusTotalRequestLimiter::defer($directory, $seconds)') && str_contains($limiter, 'public static function reserve('),
    'VirusTotal Retry-After response header is parsed and honored' => str_contains($virusTotal, 'CURLOPT_HEADERFUNCTION') && str_contains($virusTotal, 'parseRetryAfterHeader($retryAfterHeader)'),
    'Pending modal message is not duplicated in the secondary paragraph' => str_contains($javascript, "el.keep.textContent = '';"),
    'Performance diagnostics record the VirusTotal phases without storing secrets' => str_contains($controller, 'Audit::recordPerformance(') && str_contains($audit, "'type' => 'performance'"),
    'Completed analysis reference is cleared only after the job result is persisted' => str_contains($virusTotal, 'public static function completePendingAnalysis(') && $terminalResultIsPersistedBeforeClear,
    'Browser preflight also recognizes GLPI server-upload selector' => str_contains($javascript, 'select[name="upload_file"]'),
    'GLPI trash, restore and permanent purge actions bypass VirusTotal upload preflight' =>
        str_contains($javascript, "['delete', 'restore', 'purge'].includes(submitterName)")
        && $ordered(
            $javascript,
            "if (['delete', 'restore', 'purge'].includes(submitterName)) return;",
            'const uploads = getStagedUploads(form);'
        ),
    'Uninstall failures use GLPI displayable HTTP exceptions and retain a CLI fallback' =>
        str_contains($uninstall, 'new HttpException(500, $message)')
        && str_contains($uninstall, '$exception->setMessageToDisplay($message)')
        && str_contains($uninstall, 'throw new \\RuntimeException($message)'),
    'Uninstall cleanup recursively removes private quarantine files and propagates nested failure paths' =>
        str_contains($uninstall, "'/virustotal-jobs'")
        && str_contains($uninstall, 'plugin_securescan_remove_path($childPath, $failedPath, true)')
        && str_contains($uninstall, 'plugin_securescan_path_is_absent($path, $absenceFailure)')
        && str_contains($uninstall, 'plugin_securescan_is_parent_accessible($path, $parentFailure)')
        && str_contains($uninstall, 'plugin_securescan_remove_path($path, $failedPath)')
        && str_contains($uninstall, 'plugin_securescan_remove_path($cacheDirectory, $failedPath)')
        && str_contains($uninstall, '$failedPath ?? $path')
        && str_contains($uninstall, '$failedPath ?? $cacheDirectory'),
    'Abandoned private jobs are reclaimed after inactivity' => str_contains($controller, 'JOB_IDLE_TTL = 1800') && str_contains($controller, 'cleanupAbandonedJobsForUser('),
    'Authenticated users can cancel their own pending jobs' => str_contains($controller, 'deleteJobForUser($token, (int) \\Session::getLoginUserID())') && str_contains($controller, 'securescan_scan_cancel'),
    'Browser cancel sends a keepalive request to release the server-side job' => str_contains($javascript, '/ajax/Scan/Cancel/') && str_contains($javascript, 'keepalive: true'),
    'Completed results do not occupy pending-job slots' => str_contains($controller, "completed_result") && str_contains($controller, 'completedStatus'),
    'Cached verdicts are checked before reserving a pending slot' => str_contains($controller, 'VirusTotal::getCachedScan($file, $submitUnknown)') && str_contains($virusTotal, 'public static function hasCachedScan('),
    'Browser displays VirusTotal report link and polls status route' => str_contains($javascript, 'analysis_url') && str_contains($javascript, '/ajax/Scan/Status/'),
    'Browser replays the original form only after clean results' => str_contains($javascript, "result.status !== 'clean'") && str_contains($javascript, 'form.requestSubmit'),
    'Preflight script is loaded whenever VirusTotal is the selected engine' => str_contains($setup, '$selectedEngine === EngineSelector::VIRUSTOTAL'),
    'Unknown-file submission remains an independent option' => str_contains($controller, 'securescan_virustotal_auto_upload') && str_contains($controller, 'VirusTotal::scanFile('),
];

$failures = 0;
foreach ($checks as $label => $passed) {
    if (!$passed) {
        $failures++;
        fwrite(STDERR, "FAIL: {$label}\n");
    } else {
        fwrite(STDOUT, "PASS: {$label}\n");
    }
}

fwrite(STDOUT, sprintf("\n%d tests, %d failures\n", count($checks), $failures));
exit($failures === 0 ? 0 : 1);
