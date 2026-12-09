<?php

namespace GlpiPlugin\Securescan\Controller;

use Glpi\Controller\AbstractController;
use GlpiPlugin\Securescan\Audit;
use GlpiPlugin\Securescan\Config as SecureScanConfig;
use GlpiPlugin\Securescan\EngineSelector;
use GlpiPlugin\Securescan\VirusTotal;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Routing\Attribute\Route;

/**
 * Asynchronous VirusTotal preflight for GLPI's staged Document uploads.
 * Each request performs one API operation and returns immediately; no request
 * sleeps or occupies a PHP worker while VirusTotal runs its analysis.
 */
final class VirusTotalScanController extends AbstractController
{
    private const JOB_TTL = 86400;
    private const JOB_IDLE_TTL = 1800;
    private const MAX_PENDING_JOBS_PER_USER = 5;

    #[Route('/ajax/Scan/Start', name: 'securescan_scan_start', methods: ['POST'])]
    public function start(Request $request): JsonResponse
    {
        $requestStarted = microtime(true);
        if (!$this->canUsePreflight()) {
            return $this->json(['status' => 'error', 'message' => __s('You do not have permission to scan document uploads.', 'securescan')], 403);
        }

        $config = SecureScanConfig::getConfig();
        if (EngineSelector::resolve($config) !== EngineSelector::VIRUSTOTAL) {
            return $this->json(['status' => 'error', 'message' => __s('VirusTotal is not the selected SecureScan engine.', 'securescan')], 409);
        }

        $filename = $request->request->getString('filename');
        $source = $request->request->getString('source', 'tmp');
        if (!in_array($source, ['tmp', 'upload'], true)) {
            return $this->json(['status' => 'error', 'message' => __s('The staged upload could not be found. Re-select the file and try again.', 'securescan')], 400);
        }
        // GLPI_UPLOAD_DIR is shared by all users. Require Document creation
        // rights and, when supplied, update rights on the form's target item.
        if ($source === 'upload' && !self::canUseServerUpload($request)) {
            return $this->json(['status' => 'error', 'message' => __s('You do not have permission to scan document uploads.', 'securescan')], 403);
        }
        $file = self::resolveStagedFile($source, $filename);
        if ($file === null) {
            // A staging failure occurs before VirusTotal is called, so record it
            // explicitly; otherwise the user sees an error with no audit trace.
            Audit::recordPreflightFailure('staged_file_not_found', $source, $filename);
            return $this->json(['status' => 'error', 'message' => __s('The staged upload could not be found. Re-select the file and try again.', 'securescan')], 400);
        }

        $userId = (int) \Session::getLoginUserID();
        $sha256 = hash_file('sha256', $file);
        if (!is_string($sha256) || preg_match('/^[a-f0-9]{64}$/D', $sha256) !== 1) {
            return $this->json(['status' => 'error', 'message' => __s('The staged upload could not be fingerprinted safely.', 'securescan')], 400);
        }
        $submitUnknown = !empty($config['securescan_virustotal_auto_upload']);
        $reservationToken = '';

        // Completed cached verdicts do not create a pending analysis and must
        // remain available even when this user has reached the pending-job cap.
        $cachedResult = VirusTotal::getCachedScan($file, $submitUnknown);
        if ($cachedResult !== null) {
            $cachedStatus = (string) ($cachedResult['status'] ?? 'unavailable');
            $cachedResponse = [
                'status' => $cachedStatus,
                'evidence' => (string) ($cachedResult['evidence'] ?? 'cached_result'),
                'sha256' => $sha256,
                'analysis_url' => (string) ($cachedResult['report_url'] ?? VirusTotal::getFileReportUrl($sha256) ?? ''),
                'report_url' => (string) ($cachedResult['report_url'] ?? VirusTotal::getFileReportUrl($sha256) ?? ''),
                'malicious' => max(0, (int) ($cachedResult['malicious'] ?? 0)),
                'suspicious' => max(0, (int) ($cachedResult['suspicious'] ?? 0)),
                'total' => max(0, (int) ($cachedResult['total'] ?? 0)),
            ];
            if (in_array($cachedStatus, ['infected', 'suspicious', 'not_found', 'unavailable'], true)) {
                Audit::record('document_preflight', [
                    'ok' => false,
                    'status' => $cachedStatus,
                    'scan_verdict' => $cachedStatus,
                    'scan_evidence' => 'virustotal_' . substr($cachedResponse['evidence'], 0, 64),
                    'providers' => ['virustotal' => $cachedResponse],
                ], $file);
                $cachedResponse['message'] = self::messageForStatus($cachedStatus);
                if (in_array($cachedStatus, ['infected', 'suspicious'], true)) {
                    @unlink($file);
                }
            }
            return $this->json($cachedResponse);
        }

        // Reserve capacity before any possible VirusTotal submission.
        // Each browser form/tab receives an independent job token. The remote
        // VirusTotal analysis remains hash-scoped and may be reused by the API.
        $slot = self::reservePendingJobSlot($userId, $sha256, $filename, $source);
        if ($slot === null) {
            return $this->json(['status' => 'error', 'message' => __s('You already have the maximum number of pending VirusTotal analyses. Wait for one to finish before adding another file.', 'securescan')], 429);
        }
        $reservationToken = (string) ($slot['reservation_token'] ?? '');

        // Persist/release the PHP session before any outbound VirusTotal request.
        // PHP's default file-session handler locks the session until the request
        // finishes; without closing it, polling would block other GLPI tabs.
        self::releaseSessionLock();

        try {
            // This method hashes and submits if needed, but never waits for VT.
            $result = VirusTotal::scanFile($file, $submitUnknown);
        } catch (\Throwable $e) {
            \Toolbox::logDebug($e);
            $result = ['status' => 'unavailable', 'evidence' => 'preflight_exception', 'sha256' => '', 'report_url' => null];
        }

        $status = (string) ($result['status'] ?? 'unavailable');
        $response = [
            'status' => $status,
            'evidence' => (string) ($result['evidence'] ?? 'unknown'),
            'sha256' => (string) ($result['sha256'] ?? ''),
            'analysis_url' => (string) ($result['report_url'] ?? VirusTotal::getFileReportUrl((string) ($result['sha256'] ?? '')) ?? ''),
            'report_url' => (string) ($result['report_url'] ?? VirusTotal::getFileReportUrl((string) ($result['sha256'] ?? '')) ?? ''),
            'malicious' => max(0, (int) ($result['malicious'] ?? 0)),
            'suspicious' => max(0, (int) ($result['suspicious'] ?? 0)),
            'total' => max(0, (int) ($result['total'] ?? 0)),
            'timings' => is_array($result['timings'] ?? null) ? $result['timings'] : [],
        ];

        if ($status === 'pending') {
            $analysisId = $result['analysis_id'] ?? null;
            if (!is_string($analysisId) || $response['sha256'] === '') {
                self::releasePendingJobSlot($reservationToken);
                return $this->json(['status' => 'error', 'message' => __s('VirusTotal did not return a valid analysis reference.', 'securescan')], 502);
            }

            $jobCopyStarted = microtime(true);
            $token = self::createJob([
                'analysis_id' => $analysisId,
                'sha256' => $response['sha256'],
                'filename' => $filename,
                'source' => $source,
                'user_id' => $userId,
                'created_at' => time(),
                'performance' => $response['timings'],
                'poll_count' => 0,
                'analysis_poll_ms_total' => 0,
            ], $file, $reservationToken);
            if ($token === null) {
                self::releasePendingJobSlot($reservationToken);
                return $this->json(['status' => 'error', 'message' => __s('SecureScan could not save the pending analysis reference. The file was not stored.', 'securescan')], 500);
            }
            $quarantineCopyMs = max(0, (int) round((microtime(true) - $jobCopyStarted) * 1000));
            $response['timings']['quarantine_copy_ms'] = $quarantineCopyMs;
            $savedJob = self::readJob($token);
            if (is_array($savedJob)) {
                $savedJob['performance'] = is_array($savedJob['performance'] ?? null) ? $savedJob['performance'] : [];
                $savedJob['performance']['quarantine_copy_ms'] = $quarantineCopyMs;
                self::writeJob($token, $savedJob);
            }
            $response['token'] = $token;
            $response['retry_after'] = 2;
            $response['message'] = __s('VirusTotal is analyzing the file. You can continue using GLPI in other tabs; this page will resume the upload when the analysis is complete.', 'securescan');
            $response['timings']['controller_ms'] = max(0, (int) round((microtime(true) - $requestStarted) * 1000));
            Audit::recordPerformance(
                'analysis_submitted',
                'pending',
                $response['sha256'],
                is_file($file) ? (int) filesize($file) : null,
                $response['timings'],
                0,
                (int) $response['timings']['controller_ms'],
                $userId
            );
            return $this->json($response);
        }

        self::releasePendingJobSlot($reservationToken);

        if (in_array($status, ['infected', 'suspicious', 'unavailable', 'not_found'], true)) {
            Audit::record('document_preflight', [
                'ok' => false,
                'status' => $status,
                'scan_verdict' => $status,
                'scan_evidence' => 'virustotal_' . substr($response['evidence'], 0, 64),
                'providers' => ['virustotal' => $response],
            ], $file);
            $response['message'] = self::messageForStatus($status);
            if (in_array($status, ['infected', 'suspicious'], true)) {
                @unlink($file);
            }
        }

        $response['timings']['controller_ms'] = max(0, (int) round((microtime(true) - $requestStarted) * 1000));
        Audit::recordPerformance(
            'initial_lookup',
            $status,
            $response['sha256'],
            is_file($file) ? (int) filesize($file) : null,
            $response['timings'],
            0,
            (int) $response['timings']['controller_ms'],
            $userId
        );
        return $this->json($response);
    }

    #[Route('/ajax/Scan/Status/{token}', name: 'securescan_scan_status', methods: ['POST'])]
    public function status(string $token): JsonResponse
    {
        $requestStarted = microtime(true);
        if (!$this->canUsePreflight()) {
            return $this->json(['status' => 'error', 'message' => __s('You do not have permission to check this analysis.', 'securescan')], 403);
        }

        $userId = (int) \Session::getLoginUserID();
        $initialJob = self::readJob($token);
        if ($initialJob === null || (int) ($initialJob['user_id'] ?? 0) !== $userId) {
            return $this->json(['status' => 'error', 'message' => __s('The pending analysis has expired. Re-select the file to start again.', 'securescan')], 404);
        }

        // Refresh activity from the latest record while holding the shared jobs
        // lock. Never write a stale snapshot over another request's terminal result.
        $job = self::updateJob($token, static function (array $current) use ($userId): ?array {
            if ((int) ($current['user_id'] ?? 0) !== $userId) {
                return null;
            }
            $current['last_activity_at'] = time();
            return $current;
        });
        if ($job === null) {
            $currentJob = self::readJob($token);
            $httpStatus = $currentJob === null || (int) ($currentJob['user_id'] ?? 0) !== $userId ? 404 : 500;
            return $this->json(['status' => 'error', 'message' => __s('SecureScan could not refresh the pending analysis. Retry the status check; the file has not been stored.', 'securescan')], $httpStatus);
        }

        // Authentication, permission and job ownership have been checked. Release
        // PHP's session lock before file hashing and the external API call so other
        // GLPI tabs can continue using the same logged-in session.
        self::releaseSessionLock();

        // The GLPI staging directory is temporary and may be cleaned while a
        // remote analysis is pending. Poll against SecureScan's private copy,
        // then restore the original GLPI staged basename only after a clean result.
        $file = self::resolveJobFile($token);
        if ($file === null) {
            Audit::recordPreflightFailure('quarantine_file_missing', (string) ($job['source'] ?? 'tmp'), (string) ($job['filename'] ?? ''));
            self::deleteJob($token);
            return $this->json(['status' => 'error', 'message' => __s('SecureScan could not recover the protected temporary copy. Select the file again and retry.', 'securescan')], 410);
        }

        $hashCheckStarted = microtime(true);
        $actualHash = hash_file('sha256', $file);
        $hashCheckMs = max(0, (int) round((microtime(true) - $hashCheckStarted) * 1000));
        if (!is_string($actualHash) || !hash_equals((string) ($job['sha256'] ?? ''), $actualHash)) {
            Audit::recordPreflightFailure('quarantine_hash_mismatch', (string) ($job['source'] ?? 'tmp'), (string) ($job['filename'] ?? ''));
            self::deleteJob($token);
            return $this->json(['status' => 'error', 'message' => __s('The protected file copy changed during scanning. Select the file again and retry.', 'securescan')], 409);
        }

        $pollStarted = microtime(true);
        $savedResult = $job['completed_result'] ?? null;
        if (self::isTerminalResult($savedResult)) {
            $result = $savedResult;
        } else {
            // A different tab or user may already have completed this same hash.
            // Reuse that terminal cache before polling a remote analysis again.
            $cachedResult = VirusTotal::getApprovedScan($file);
            if (in_array($cachedResult['status'] ?? '', ['clean', 'infected', 'suspicious'], true)) {
                $result = $cachedResult;
            } else {
                try {
                    // Exactly one GET /analyses/{id} per request; no sleep/wait loop.
                    $result = VirusTotal::pollAnalysis((string) $job['sha256'], (string) $job['analysis_id']);
                } catch (\Throwable $e) {
                    \Toolbox::logDebug($e);
                    $result = [
                        'status' => 'pending',
                        'evidence' => 'analysis_poll_exception',
                        'sha256' => (string) $job['sha256'],
                        'retry_after' => 15,
                    ];
                }
            }
        }

        $pollWallMs = max(0, (int) round((microtime(true) - $pollStarted) * 1000));
        $resultStatus = (string) ($result['status'] ?? 'unavailable');
        $resultEvidence = (string) ($result['evidence'] ?? 'unknown');

        // Merge diagnostics into the latest on-disk record. If another Status
        // request saved a terminal verdict while this request was polling, keep
        // that verdict and return it instead of reviving the old pending snapshot.
        $job = self::updateJob($token, static function (array $current) use ($result, $resultEvidence, $pollWallMs, $hashCheckMs): array {
            if (self::isTerminalResult($current['completed_result'] ?? null)) {
                return $current;
            }

            if (!in_array($resultEvidence, ['local_rate_limit', 'local_limiter_storage_error'], true)) {
                $current['poll_count'] = max(0, (int) ($current['poll_count'] ?? 0)) + 1;
            }
            $current['analysis_poll_ms_total'] = max(0, (int) ($current['analysis_poll_ms_total'] ?? 0))
                + max(0, (int) ($result['timings']['analysis_poll_ms'] ?? $pollWallMs));
            $performance = is_array($current['performance'] ?? null) ? $current['performance'] : [];
            $performance['quarantine_hash_ms'] = max(0, (int) ($performance['quarantine_hash_ms'] ?? 0)) + $hashCheckMs;
            $current['performance'] = $performance;
            if (self::isTerminalResult($result)) {
                $current['completed_result'] = $result;
            }
            $current['last_activity_at'] = max(time(), (int) ($current['last_activity_at'] ?? 0));
            return $current;
        });
        if ($job === null) {
            return $this->json(['status' => 'error', 'message' => __s('SecureScan could not save the analysis state. Retry the status check; the file has not been stored.', 'securescan')], 500);
        }

        $savedResult = $job['completed_result'] ?? null;
        if (self::isTerminalResult($savedResult)) {
            $result = $savedResult;
            $status = (string) $result['status'];
            // Clear the remote reference only after a terminal result exists in
            // the durable per-job record. A failed update above leaves it intact.
            VirusTotal::completePendingAnalysis((string) ($job['sha256'] ?? ''));
        } else {
            $status = (string) ($result['status'] ?? 'unavailable');
        }

        $response = [
            'status' => $status,
            'evidence' => (string) ($result['evidence'] ?? 'unknown'),
            'sha256' => (string) ($result['sha256'] ?? $job['sha256']),
            'analysis_url' => (string) ($result['report_url'] ?? VirusTotal::getFileReportUrl((string) $job['sha256']) ?? ''),
            'malicious' => max(0, (int) ($result['malicious'] ?? 0)),
            'suspicious' => max(0, (int) ($result['suspicious'] ?? 0)),
            'total' => max(0, (int) ($result['total'] ?? 0)),
        ];
        $jobPerformance = is_array($job['performance'] ?? null) ? $job['performance'] : [];

        if ($status === 'pending') {
            // Diagnostics are best-effort, but the latest job record has already
            // been merged under lock, so this response cannot erase a terminal one.
            $successfulPolls = max(0, (int) ($job['poll_count'] ?? 0));
            $defaultRetryAfter = $successfulPolls <= 1 ? 6 : 15;
            $response['retry_after'] = max(1, min(600, (int) ($result['retry_after'] ?? $defaultRetryAfter)));
            $response['token'] = $token;
            return $this->json($response);
        }

        $jobPerformance['analysis_poll_ms_total'] = max(0, (int) ($job['analysis_poll_ms_total'] ?? 0));
        $jobPerformance['analysis_poll_ms'] = max(0, (int) ($result['timings']['analysis_poll_ms'] ?? 0));
        foreach (['analysis_connect_ms', 'analysis_tls_ms', 'analysis_first_byte_ms'] as $timingKey) {
            if (isset($result['timings'][$timingKey])) {
                $jobPerformance[$timingKey] = max(0, (int) $result['timings'][$timingKey]);
            }
        }
        $jobPerformance['controller_ms'] = max(0, (int) round((microtime(true) - $requestStarted) * 1000));
        Audit::recordPerformance(
            'analysis_completed',
            $status,
            (string) ($job['sha256'] ?? ''),
            is_file($file) ? (int) filesize($file) : null,
            $jobPerformance,
            (int) ($job['poll_count'] ?? 0),
            max(0, (time() - (int) ($job['created_at'] ?? time())) * 1000),
            (int) ($job['user_id'] ?? 0)
        );

        if ($status === 'clean') {
            $restoreStarted = microtime(true);
            $restored = self::restoreStagedFile(
                (string) ($job['source'] ?? 'tmp'),
                (string) ($job['filename'] ?? ''),
                $file,
                (string) ($job['sha256'] ?? ''),
                $token
            );
            if ($restored === null) {
                // The VirusTotal result is already terminal and saved in the job.
                // Keep the browser polling this endpoint; the next request retries
                // only the local restore step and does not call VirusTotal again.
                $response['status'] = 'pending';
                $response['evidence'] = 'approved_waiting_for_staged_restore';
                $response['retry_after'] = 5;
                $response['token'] = $token;
                $response['message'] = __s('VirusTotal approved the file. SecureScan is restoring it to GLPI temporary storage before continuing.', 'securescan');
                return $this->json($response);
            }
            $restoreMs = max(0, (int) round((microtime(true) - $restoreStarted) * 1000));
            Audit::recordPerformance(
                'staged_file_restored',
                'clean',
                (string) ($job['sha256'] ?? ''),
                is_file($restored) ? (int) filesize($restored) : null,
                ['staged_restore_ms' => $restoreMs],
                (int) ($job['poll_count'] ?? 0),
                null,
                (int) ($job['user_id'] ?? 0)
            );
            self::deleteJob($token);
            return $this->json($response);
        }

        Audit::record('document_preflight', [
            'ok' => false,
            'status' => $status,
            'scan_verdict' => $status,
            'scan_evidence' => 'virustotal_' . substr($response['evidence'], 0, 64),
            'providers' => ['virustotal' => $response],
        ], $file);
        $response['message'] = self::messageForStatus($status);
        if (in_array($status, ['infected', 'suspicious'], true)) {
            $staged = self::resolveStagedFile((string) ($job['source'] ?? 'tmp'), (string) ($job['filename'] ?? ''));
            if ($staged !== null) {
                @unlink($staged);
            }
        }
        self::deleteJob($token);

        return $this->json($response);
    }

    #[Route('/ajax/Scan/Cancel/{token}', name: 'securescan_scan_cancel', methods: ['POST'])]
    public function cancel(string $token): JsonResponse
    {
        if (!$this->canUsePreflight()) {
            return $this->json(['status' => 'error', 'message' => __s('You do not have permission to check this analysis.', 'securescan')], 403);
        }

        $deleted = self::deleteJobForUser($token, (int) \Session::getLoginUserID());
        if ($deleted === false) {
            return $this->json(['status' => 'error', 'message' => __s('The pending analysis has expired. Re-select the file to start again.', 'securescan')], 404);
        }
        if ($deleted === null) {
            return $this->json(['status' => 'error', 'message' => __s('SecureScan could not remove the protected analysis files. Retry cancellation.', 'securescan')], 500);
        }

        return $this->json(['status' => 'cancelled']);
    }

    private function canUsePreflight(): bool
    {
        // The browser sends a basename, never an arbitrary path. The resolver
        // accepts only an existing regular staged file below GLPI's own temp or
        // upload directory, and pending jobs remain bound to this session user.
        // Do not substitute the global Document right here: GLPI accepts some
        // ticket/follow-up attachments for profiles without that global right.
        // The normal target-item and Document persistence authorization remains
        // the final gate before GLPI stores the document.
        return (int) \Session::getLoginUserID() > 0;
    }

    private static function canUseServerUpload(Request $request): bool
    {
        $existingDocumentId = $request->request->getInt('existing_document_id');
        if ($existingDocumentId > 0) {
            if (!class_exists(\Document::class)) {
                return false;
            }
            try {
                $document = new \Document();
                if (!$document->can($existingDocumentId, UPDATE)) {
                    return false;
                }
            } catch (\Throwable) {
                return false;
            }
        } elseif (!\Session::haveRight(\Document::$rightname, CREATE)) {
            return false;
        }

        $itemtype = $request->request->getString('target_itemtype');
        $itemsId = $request->request->getInt('target_items_id');
        if ($itemtype === '' && $itemsId === 0) {
            return true;
        }
        if ($itemtype === '' || $itemsId <= 0 || !class_exists($itemtype)
            || !is_subclass_of($itemtype, \CommonDBTM::class)
        ) {
            return false;
        }
        try {
            $item = new $itemtype();
            return $item->can($itemsId, UPDATE);
        } catch (\Throwable) {
            return false;
        }
    }

    private function json(array $data, int $status = 200): JsonResponse
    {
        $response = new JsonResponse($data, $status);
        $response->headers->set('Cache-Control', 'no-store, private');
        $response->headers->set('X-Content-Type-Options', 'nosniff');
        return $response;
    }

    private static function releaseSessionLock(): void
    {
        if (function_exists('session_status') && session_status() === PHP_SESSION_ACTIVE) {
            @session_write_close();
        }
    }

    private static function messageForStatus(string $status): string
    {
        return match ($status) {
            'infected' => __s('VirusTotal detected malicious content. SecureScan rejected the file.', 'securescan'),
            'suspicious' => __s('VirusTotal marked the file as suspicious. SecureScan rejected the file.', 'securescan'),
            'not_found' => __s('VirusTotal has no completed report for this file. The file was not stored.', 'securescan'),
            default => __s('VirusTotal could not verify the file. SecureScan rejected the upload.', 'securescan'),
        };
    }

    private static function resolveStagedFile(string $source, string $filename): ?string
    {
        $directory = match ($source) {
            'tmp' => defined('GLPI_TMP_DIR') ? GLPI_TMP_DIR : null,
            'upload' => defined('GLPI_UPLOAD_DIR') ? GLPI_UPLOAD_DIR : null,
            default => null,
        };
        if (!is_string($directory) || !self::isSafeStagedFilename($filename)) {
            return null;
        }

        $base = realpath($directory);
        $path = $base === false ? false : realpath($base . DIRECTORY_SEPARATOR . $filename);
        if ($base === false || $path === false || is_link($base . DIRECTORY_SEPARATOR . $filename)
            || !str_starts_with($path, rtrim($base, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR)
            || !is_file($path) || !is_readable($path)
        ) {
            return null;
        }
        return $path;
    }

    private static function jobsDirectory(bool $create = false): ?string
    {
        if (!defined('GLPI_PLUGIN_DOC_DIR')) {
            return null;
        }
        $base = rtrim((string) GLPI_PLUGIN_DOC_DIR, '/\\') . DIRECTORY_SEPARATOR . 'securescan';
        $directory = $base . DIRECTORY_SEPARATOR . 'virustotal-jobs';
        if (is_link($base) || is_link($directory)) {
            return null;
        }
        if (!is_dir($directory) && (!$create || (!@mkdir($directory, 0o700, true) && !is_dir($directory)))) {
            return null;
        }
        @chmod($base, 0o700);
        @chmod($directory, 0o700);
        return $directory;
    }

    /**
     * Re-check a path for a symbolic link after filesystem operations.
     *
     * This method call intentionally avoids treating an earlier is_link()
     * result as a guarantee about a later filesystem state.
     */
    private static function isSymbolicLink(string $path): bool
    {
        return is_link($path);
    }

    /**
     * Re-check the file type after acquiring the jobs lock without relying on
     * cached metadata from the earlier filesystem check.
     *
     * @phpstan-impure
     */
    private static function isRegularFile(string $path): bool
    {
        clearstatcache(true, $path);
        return is_file($path);
    }

    private static function isSafeStagedFilename(string $filename): bool
    {
        // GLPI prepends a random upload tag to the user's original filename.
        // Original names may contain spaces, accents and parentheses; only path
        // separators, control characters and filesystem-reserved characters are
        // rejected. Realpath containment is still checked by resolveStagedFile().
        return $filename !== ''
            && $filename !== '.'
            && $filename !== '..'
            && strlen($filename) <= 255
            && preg_match('/[<>:"\/\\\\|?*\x00-\x1F\x7F]/', $filename) !== 1;
    }

    private static function reservePendingJobSlot(int $userId, string $sha256, string $filename, string $source): ?array
    {
        $directory = self::jobsDirectory(true);
        if ($directory === null) {
            return null;
        }
        $lockPath = $directory . DIRECTORY_SEPARATOR . '.jobs.lock';
        if (is_link($lockPath)) {
            return null;
        }
        $lock = @fopen($lockPath, 'c');
        if ($lock === false || self::isSymbolicLink($lockPath)) {
            if (is_resource($lock)) {
                fclose($lock);
            }
            return null;
        }
        @chmod($lockPath, 0o600);
        if (!flock($lock, LOCK_EX)) {
            fclose($lock);
            return null;
        }
        try {
            self::cleanupExpiredJobs($directory);
            self::cleanupAbandonedJobsForUser($directory, $userId);
            $activeReservations = self::countActiveReservationsForUser($directory, $userId);
            if (self::countActiveJobsForUser($directory, $userId) + $activeReservations >= self::MAX_PENDING_JOBS_PER_USER) {
                return null;
            }
            $token = bin2hex(random_bytes(24));
            $path = $directory . DIRECTORY_SEPARATOR . '.reservation-' . $token . '.json';
            $temporary = $path . '.tmp';
            $json = json_encode([
                'user_id' => $userId,
                'sha256' => $sha256,
                'filename' => $filename,
                'source' => $source,
                'created_at' => time(),
            ], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
            if (@file_put_contents($temporary, $json, LOCK_EX) !== strlen($json) || !@rename($temporary, $path)) {
                @unlink($temporary);
                @unlink($path);
                return null;
            }
            @chmod($path, 0o600);
            return ['reservation_token' => $token];
        } catch (\Throwable) {
            return null;
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    private static function releasePendingJobSlot(string $token): void
    {
        if (preg_match('/^[a-f0-9]{48}$/D', $token) !== 1) {
            return;
        }
        $directory = self::jobsDirectory();
        if ($directory === null) {
            return;
        }
        $lockPath = $directory . DIRECTORY_SEPARATOR . '.jobs.lock';
        if (is_link($lockPath)) {
            return;
        }
        $lock = @fopen($lockPath, 'c');
        if ($lock === false || self::isSymbolicLink($lockPath)) {
            if (is_resource($lock)) {
                fclose($lock);
            }
            return;
        }
        @chmod($lockPath, 0o600);
        if (!flock($lock, LOCK_EX)) {
            fclose($lock);
            return;
        }
        try {
            self::removePendingJobSlotLocked($directory, $token);
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    private static function createJob(array $job, string $sourceFile, string $reservationToken = ''): ?string
    {
        $directory = self::jobsDirectory(true);
        if ($directory === null || !is_file($sourceFile) || !is_readable($sourceFile)) {
            return null;
        }

        // Serialize deduplication, per-user caps and job creation to prevent
        // concurrent requests racing past the limit.
        $lockPath = $directory . DIRECTORY_SEPARATOR . '.jobs.lock';
        if (is_link($lockPath)) {
            return null;
        }
        $lock = @fopen($lockPath, 'c');
        if ($lock === false || self::isSymbolicLink($lockPath)) {
            if (is_resource($lock)) {
                fclose($lock);
            }
            return null;
        }
        @chmod($lockPath, 0o600);
        if (!flock($lock, LOCK_EX)) {
            fclose($lock);
            return null;
        }

        try {
            if ($reservationToken !== '' && !self::hasPendingJobSlotReservation($directory, $reservationToken, $job)) {
                return null;
            }
            self::cleanupExpiredJobs($directory);
            self::cleanupAbandonedJobsForUser($directory, (int) ($job['user_id'] ?? 0));
            $userId = (int) ($job['user_id'] ?? 0);

            // Internal callers without a reservation are idempotent: reuse the
            // existing private copy for an identical active job. Browser starts
            // always carry a reservation, preserving one independent token per tab.
            if ($reservationToken === '') {
                foreach (glob($directory . DIRECTORY_SEPARATOR . '*.json') ?: [] as $existingPath) {
                    if (is_link($existingPath) || !is_file($existingPath)) {
                        continue;
                    }
                    $existingToken = basename($existingPath, '.json');
                    if (preg_match('/^[a-f0-9]{48}$/D', $existingToken) !== 1) {
                        continue;
                    }
                    $existingJob = json_decode((string) @file_get_contents($existingPath), true);
                    if (!is_array($existingJob)
                        || (int) ($existingJob['user_id'] ?? -1) !== $userId
                        || (string) ($existingJob['sha256'] ?? '') !== (string) ($job['sha256'] ?? '')
                        || (string) ($existingJob['filename'] ?? '') !== (string) ($job['filename'] ?? '')
                        || (string) ($existingJob['source'] ?? '') !== (string) ($job['source'] ?? '')
                        || (string) ($existingJob['analysis_id'] ?? '') !== (string) ($job['analysis_id'] ?? '')
                        || isset($existingJob['completed_result'])
                        || (string) ($existingJob['quarantine_file'] ?? '') !== $existingToken . '.bin'
                    ) {
                        continue;
                    }
                    $existingCopy = $directory . DIRECTORY_SEPARATOR . $existingToken . '.bin';
                    if (!is_link($existingCopy) && is_file($existingCopy) && is_readable($existingCopy)) {
                        return $existingToken;
                    }
                }
            }

            $otherReservations = self::countActiveReservationsForUser($directory, $userId, $reservationToken);
            if (self::countActiveJobsForUser($directory, $userId) + $otherReservations >= self::MAX_PENDING_JOBS_PER_USER) {
                return null;
            }

            $token = bin2hex(random_bytes(24));
            $quarantinePath = $directory . DIRECTORY_SEPARATOR . $token . '.bin';
            $quarantineTemporary = $quarantinePath . '.tmp';
            if (!@copy($sourceFile, $quarantineTemporary)) {
                return null;
            }
            @chmod($quarantineTemporary, 0o600);
            $copiedHash = hash_file('sha256', $quarantineTemporary);
            if (!is_string($copiedHash) || !hash_equals((string) ($job['sha256'] ?? ''), $copiedHash)
                || !@rename($quarantineTemporary, $quarantinePath)
            ) {
                @unlink($quarantineTemporary);
                @unlink($quarantinePath);
                return null;
            }
            @chmod($quarantinePath, 0o600);

            $job['quarantine_file'] = $token . '.bin';
            $job['last_activity_at'] = max(1, (int) ($job['last_activity_at'] ?? time()));
            $path = $directory . DIRECTORY_SEPARATOR . $token . '.json';
            $temporary = $path . '.tmp';
            try {
                $json = json_encode($job, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
            } catch (\JsonException) {
                @unlink($quarantinePath);
                return null;
            }
            if (@file_put_contents($temporary, $json, LOCK_EX) === false) {
                @unlink($quarantinePath);
                return null;
            }
            @chmod($temporary, 0o600);
            if (!@rename($temporary, $path)) {
                @unlink($temporary);
                @unlink($quarantinePath);
                return null;
            }
            // Publish the job and consume its reservation under one lock. This
            // keeps concurrent starts from counting both the new job and the
            // reservation that admitted it.
            self::removePendingJobSlotLocked($directory, $reservationToken);
            return $token;
        } catch (\Throwable) {
            return null;
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    private static function hasPendingJobSlotReservation(string $directory, string $token, array $job): bool
    {
        if (preg_match('/^[a-f0-9]{48}$/D', $token) !== 1) {
            return false;
        }
        $path = $directory . DIRECTORY_SEPARATOR . '.reservation-' . $token . '.json';
        if (is_link($path) || !is_file($path)) {
            return false;
        }
        $reservation = json_decode((string) @file_get_contents($path), true);
        $created = is_array($reservation) ? (int) ($reservation['created_at'] ?? 0) : 0;
        return is_array($reservation)
            && $created > 0
            && time() - $created <= 300
            && (int) ($reservation['user_id'] ?? -1) === (int) ($job['user_id'] ?? 0)
            && hash_equals((string) ($reservation['sha256'] ?? ''), (string) ($job['sha256'] ?? ''))
            && (string) ($reservation['filename'] ?? '') === (string) ($job['filename'] ?? '')
            && (string) ($reservation['source'] ?? '') === (string) ($job['source'] ?? '');
    }

    /** Remove a reservation while the shared jobs lock is already held. */
    private static function removePendingJobSlotLocked(string $directory, string $token): void
    {
        if (preg_match('/^[a-f0-9]{48}$/D', $token) !== 1) {
            return;
        }
        $path = $directory . DIRECTORY_SEPARATOR . '.reservation-' . $token . '.json';
        if (!is_link($path) && is_file($path)) {
            @unlink($path);
        }
    }

    private static function countActiveReservationsForUser(string $directory, int $userId, string $excludeToken = ''): int
    {
        $count = 0;
        $now = time();
        foreach (glob($directory . DIRECTORY_SEPARATOR . '.reservation-*.json') ?: [] as $path) {
            if (is_link($path) || !is_file($path)) {
                continue;
            }
            $token = substr(basename($path), strlen('.reservation-'), -strlen('.json'));
            $reservation = json_decode((string) @file_get_contents($path), true);
            $created = is_array($reservation) ? (int) ($reservation['created_at'] ?? 0) : 0;
            if (!is_array($reservation) || $created <= 0 || $now - $created > 300) {
                @unlink($path);
                continue;
            }
            if ($token !== $excludeToken && (int) ($reservation['user_id'] ?? -1) === $userId) {
                $count++;
            }
        }
        return $count;
    }

    /**
     * Reclaim analyses whose browser has stopped polling. Active requests refresh
     * last_activity_at; completed remote verdicts are retained for local restore
     * but do not consume a pending-analysis slot.
     */
    private static function cleanupAbandonedJobsForUser(string $directory, int $userId): void
    {
        $now = time();
        foreach (glob($directory . DIRECTORY_SEPARATOR . '*.json') ?: [] as $path) {
            if (is_link($path) || !is_file($path)) {
                continue;
            }
            $job = json_decode((string) @file_get_contents($path), true);
            if (!is_array($job) || (int) ($job['user_id'] ?? -1) !== $userId) {
                continue;
            }
            $completedStatus = (string) ($job['completed_result']['status'] ?? '');
            if (in_array($completedStatus, ['clean', 'infected', 'suspicious', 'unavailable'], true)) {
                continue;
            }
            $lastActivity = (int) ($job['last_activity_at'] ?? $job['created_at'] ?? 0);
            if ($lastActivity > 0 && $now - $lastActivity > self::JOB_IDLE_TTL) {
                self::deleteJobFilesLocked($directory, basename($path, '.json'));
            }
        }
    }

    private static function deleteJobFilesLocked(string $directory, string $token): bool
    {
        if (preg_match('/^[a-f0-9]{48}$/D', $token) !== 1) {
            return false;
        }

        $quarantine = $directory . DIRECTORY_SEPARATOR . $token . '.bin';
        $metadata = $directory . DIRECTORY_SEPARATOR . $token . '.json';
        foreach ([$quarantine, $metadata] as $path) {
            if (is_link($path)) {
                return false;
            }
            clearstatcache(true, $path);
            if (file_exists($path) && !is_file($path)) {
                return false;
            }
        }

        // Delete the protected bytes first. Keep the owner record if unlink fails,
        // so the same authenticated user can retry cleanup later.
        if (is_file($quarantine) && !@unlink($quarantine)) {
            return false;
        }
        clearstatcache(true, $quarantine);
        if (file_exists($quarantine) || is_link($quarantine)) {
            return false;
        }

        if (is_file($metadata) && !@unlink($metadata)) {
            return false;
        }
        clearstatcache(true, $metadata);
        return !file_exists($metadata) && !is_link($metadata);
    }

    private static function countActiveJobsForUser(string $directory, int $userId): int
    {
        $count = 0;
        $now = time();
        foreach (glob($directory . DIRECTORY_SEPARATOR . '*.json') ?: [] as $path) {
            if (is_link($path) || !is_file($path)) {
                continue;
            }
            $raw = @file_get_contents($path);
            $job = is_string($raw) ? json_decode($raw, true) : null;
            if (!is_array($job)
                || (int) ($job['user_id'] ?? -1) !== $userId
                || (int) ($job['created_at'] ?? 0) <= 0
                || $now - (int) $job['created_at'] > self::JOB_TTL
            ) {
                continue;
            }
            $completedStatus = (string) ($job['completed_result']['status'] ?? '');
            if (in_array($completedStatus, ['clean', 'infected', 'suspicious', 'unavailable'], true)) {
                continue;
            }
            $lastActivity = (int) ($job['last_activity_at'] ?? $job['created_at']);
            if ($lastActivity <= 0 || $now - $lastActivity > self::JOB_IDLE_TTL) {
                continue;
            }
            // A completed VirusTotal approval no longer occupies a pending slot.
            // Check its recorded hash directly; never hash quarantine files under
            // the shared jobs lock.
            $sha256 = (string) ($job['sha256'] ?? '');
            if (VirusTotal::hasApprovedScanForHash($sha256)) {
                continue;
            }
            $count++;
        }
        return $count;
    }

    private static function resolveJobFile(string $token): ?string
    {
        if (preg_match('/^[a-f0-9]{48}$/D', $token) !== 1) {
            return null;
        }
        $directory = self::jobsDirectory();
        $base = $directory !== null ? realpath($directory) : false;
        if ($base === false) {
            return null;
        }
        $candidate = $base . DIRECTORY_SEPARATOR . $token . '.bin';
        if (is_link($candidate)) {
            return null;
        }
        $path = realpath($candidate);
        if ($path === false
            || !str_starts_with($path, rtrim($base, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR)
            || !is_file($path)
            || !is_readable($path)
        ) {
            return null;
        }
        return $path;
    }

    private static function writeJob(string $token, array $job): bool
    {
        return self::updateJob($token, static function (array $current) use ($job): array {
            $merged = array_replace($current, $job);
            $merged['last_activity_at'] = max(
                (int) ($current['last_activity_at'] ?? 0),
                (int) ($job['last_activity_at'] ?? 0)
            );
            return $merged;
        }) !== null;
    }

    /**
     * Read, mutate and atomically publish the latest job while holding the same
     * lock used for admission and deletion. A terminal verdict is immutable once
     * saved, preventing a stale pending request from overwriting it.
     *
     * @param callable(array<string, mixed>): (array<string, mixed>|null) $mutator
     * @return array<string, mixed>|null
     */
    private static function updateJob(string $token, callable $mutator): ?array
    {
        if (preg_match('/^[a-f0-9]{48}$/D', $token) !== 1) {
            return null;
        }
        $directory = self::jobsDirectory();
        if ($directory === null) {
            return null;
        }
        $path = $directory . DIRECTORY_SEPARATOR . $token . '.json';
        $lockPath = $directory . DIRECTORY_SEPARATOR . '.jobs.lock';
        if (is_link($path) || !self::isRegularFile($path) || is_link($lockPath)) {
            return null;
        }
        $lock = @fopen($lockPath, 'c');
        if ($lock === false || self::isSymbolicLink($lockPath)) {
            if (is_resource($lock)) {
                fclose($lock);
            }
            return null;
        }
        @chmod($lockPath, 0o600);
        if (!flock($lock, LOCK_EX)) {
            fclose($lock);
            return null;
        }

        try {
            if (self::isSymbolicLink($path) || !self::isRegularFile($path)) {
                return null;
            }
            $raw = @file_get_contents($path);
            $current = is_string($raw) ? json_decode($raw, true) : null;
            if (!is_array($current)) {
                return null;
            }
            $updated = $mutator($current);
            if (!is_array($updated)) {
                return null;
            }

            if (self::isTerminalResult($current['completed_result'] ?? null)) {
                $updated['completed_result'] = $current['completed_result'];
            }
            $updated['last_activity_at'] = max(
                (int) ($current['last_activity_at'] ?? 0),
                (int) ($updated['last_activity_at'] ?? 0)
            );

            $temporary = $path . '.' . bin2hex(random_bytes(6)) . '.tmp';
            $json = json_encode($updated, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
            if (@file_put_contents($temporary, $json, LOCK_EX) !== strlen($json)) {
                @unlink($temporary);
                return null;
            }
            @chmod($temporary, 0o600);
            $backup = $path . '.' . bin2hex(random_bytes(6)) . '.bak';
            if (!@rename($path, $backup)) {
                @unlink($temporary);
                return null;
            }
            if (!@rename($temporary, $path)) {
                @rename($backup, $path);
                @unlink($temporary);
                return null;
            }
            @unlink($backup);
            return $updated;
        } catch (\Throwable) {
            return null;
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    /** @param mixed $result */
    private static function isTerminalResult(mixed $result): bool
    {
        return is_array($result)
            && in_array((string) ($result['status'] ?? ''), ['clean', 'infected', 'suspicious', 'unavailable', 'not_found'], true);
    }

    private static function restoreStagedFile(
        string $source,
        string $filename,
        string $quarantineFile,
        string $expectedHash,
        string $token
    ): ?string {
        $existing = self::resolveStagedFile($source, $filename);
        if ($existing !== null) {
            $existingHash = hash_file('sha256', $existing);
            return is_string($existingHash) && hash_equals($expectedHash, $existingHash) ? $existing : null;
        }

        $directory = match ($source) {
            'tmp' => defined('GLPI_TMP_DIR') ? GLPI_TMP_DIR : null,
            'upload' => defined('GLPI_UPLOAD_DIR') ? GLPI_UPLOAD_DIR : null,
            default => null,
        };
        if (!is_string($directory) || !self::isSafeStagedFilename($filename)) {
            return null;
        }
        $base = realpath($directory);
        if ($base === false || !is_dir($base) || !is_writable($base)) {
            return null;
        }
        $target = $base . DIRECTORY_SEPARATOR . $filename;
        if (file_exists($target) || is_link($target)) {
            return null;
        }

        $temporary = $base . DIRECTORY_SEPARATOR . '.securescan-' . $token . '.tmp';
        if (is_link($temporary) || file_exists($temporary) || !@copy($quarantineFile, $temporary)) {
            return null;
        }
        @chmod($temporary, 0o600);
        $restoredHash = hash_file('sha256', $temporary);
        if (!is_string($restoredHash) || !hash_equals($expectedHash, $restoredHash) || !@rename($temporary, $target)) {
            @unlink($temporary);
            return null;
        }

        return self::resolveStagedFile($source, $filename);
    }

    /**
     * Opportunistically clean abandoned private job files at most once per hour.
     * Called from plugin initialization for authenticated GLPI requests.
     */
    public static function cleanupExpiredJobsOnRequest(): void
    {
        $directory = self::jobsDirectory();
        if ($directory === null) {
            return;
        }

        $marker = $directory . DIRECTORY_SEPARATOR . '.cleanup-check';
        // Remember whether this marker existed before fopen('c') creates it.
        $markerExisted = !is_link($marker) && is_file($marker);
        $handle = @fopen($marker, 'c');
        if ($handle === false) {
            return;
        }
        @chmod($marker, 0o600);
        if (flock($handle, LOCK_EX)) {
            clearstatcache(true, $marker);
            $modified = @filemtime($marker);
            if (!$markerExisted || !is_int($modified) || $modified <= 0 || time() - $modified >= 3600) {
                self::cleanupExpiredJobs($directory);
                @touch($marker);
            }
            flock($handle, LOCK_UN);
        }
        fclose($handle);
    }

    private static function cleanupExpiredJobs(string $directory): void
    {
        $now = time();
        $paths = array_merge(
            glob($directory . DIRECTORY_SEPARATOR . '*.json') ?: [],
            glob($directory . DIRECTORY_SEPARATOR . '*.bin') ?: [],
            glob($directory . DIRECTORY_SEPARATOR . '*.tmp') ?: [],
            glob($directory . DIRECTORY_SEPARATOR . '*.bak') ?: [],
            glob($directory . DIRECTORY_SEPARATOR . '.reservation-*.json') ?: []
        );
        foreach ($paths as $path) {
            if (is_link($path) || !is_file($path)) {
                continue;
            }
            $modified = @filemtime($path);
            $ttl = str_starts_with(basename($path), '.reservation-') ? 300 : self::JOB_TTL;
            if (is_int($modified) && $modified > 0 && $now - $modified > $ttl) {
                @unlink($path);
            }
        }
    }

    private static function readJob(string $token): ?array
    {
        if (preg_match('/^[a-f0-9]{48}$/D', $token) !== 1) {
            return null;
        }
        $directory = self::jobsDirectory();
        if ($directory === null) {
            return null;
        }
        $path = $directory . DIRECTORY_SEPARATOR . $token . '.json';
        if (is_link($path) || !is_file($path) || !is_readable($path)) {
            return null;
        }
        $raw = @file_get_contents($path);
        $job = is_string($raw) ? json_decode($raw, true) : null;
        $created = is_array($job) ? (int) ($job['created_at'] ?? 0) : 0;
        if (!is_array($job) || $created <= 0 || time() - $created > self::JOB_TTL) {
            self::deleteJob($token);
            return null;
        }
        return $job;
    }

    private static function deleteJob(string $token): bool
    {
        if (preg_match('/^[a-f0-9]{48}$/D', $token) !== 1) {
            return false;
        }
        $directory = self::jobsDirectory();
        if ($directory === null) {
            return false;
        }
        $lockPath = $directory . DIRECTORY_SEPARATOR . '.jobs.lock';
        if (is_link($lockPath)) {
            return false;
        }
        $lock = @fopen($lockPath, 'c');
        if ($lock === false || self::isSymbolicLink($lockPath)) {
            if (is_resource($lock)) {
                fclose($lock);
            }
            return false;
        }
        @chmod($lockPath, 0o600);
        if (!flock($lock, LOCK_EX)) {
            fclose($lock);
            return false;
        }
        try {
            return self::deleteJobFilesLocked($directory, $token);
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    private static function deleteJobForUser(string $token, int $userId): ?bool
    {
        if ($userId <= 0) {
            return false;
        }
        $job = self::readJob($token);
        if ($job === null || (int) ($job['user_id'] ?? 0) !== $userId) {
            return false;
        }
        if (self::deleteJob($token)) {
            return true;
        }

        $directory = self::jobsDirectory();
        $metadata = $directory !== null ? $directory . DIRECTORY_SEPARATOR . $token . '.json' : null;
        // A remaining metadata file proves that deletion failed. Do not expose
        // whether a token exists to a caller who does not own it.
        return is_string($metadata) && !is_link($metadata) && is_file($metadata) ? null : false;
    }
}
