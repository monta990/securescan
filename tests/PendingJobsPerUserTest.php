<?php

declare(strict_types=1);

namespace Glpi\Controller {
    abstract class AbstractController
    {
    }
}

namespace GlpiPlugin\Securescan {
    final class Config
    {
        public static function getVirusTotalApiKey(): string
        {
            return 'test-api-key';
        }
    }
}

namespace {
    $base = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'securescan-pending-cap-' . bin2hex(random_bytes(8));
    mkdir($base, 0700, true);
    define('GLPI_PLUGIN_DOC_DIR', $base);

    require_once __DIR__ . '/../src/VirusTotal.php';
    require_once __DIR__ . '/../src/Controller/VirusTotalScanController.php';

    use GlpiPlugin\Securescan\Controller\VirusTotalScanController;
    use GlpiPlugin\Securescan\VirusTotal;

    $create = new ReflectionMethod(VirusTotalScanController::class, 'createJob');
    $create->setAccessible(true);
    $read = new ReflectionMethod(VirusTotalScanController::class, 'readJob');
    $read->setAccessible(true);
    $write = new ReflectionMethod(VirusTotalScanController::class, 'writeJob');
    $write->setAccessible(true);
    $reserve = new ReflectionMethod(VirusTotalScanController::class, 'reservePendingJobSlot');
    $reserve->setAccessible(true);
    $release = new ReflectionMethod(VirusTotalScanController::class, 'releasePendingJobSlot');
    $release->setAccessible(true);
    $cancelForUser = new ReflectionMethod(VirusTotalScanController::class, 'deleteJobForUser');
    $cancelForUser->setAccessible(true);
    $storeApproved = new ReflectionMethod(VirusTotal::class, 'storeApprovedScan');
    $idleTtl = (int) (new ReflectionClass(VirusTotalScanController::class))->getConstant('JOB_IDLE_TTL');

    $sourceDir = $base . '/source';
    mkdir($sourceDir, 0700, true);
    $makeSource = static function (string $name, string $contents) use ($sourceDir): string {
        $path = $sourceDir . DIRECTORY_SEPARATOR . $name;
        file_put_contents($path, $contents);
        return $path;
    };
    $makeJob = static function (string $source, int $userId, string $filename, ?array $extra = null): array {
        $job = [
            'analysis_id' => 'analysis-' . basename($source),
            'sha256' => hash_file('sha256', $source),
            'filename' => $filename,
            'source' => 'tmp',
            'user_id' => $userId,
            'created_at' => time(),
            'last_activity_at' => time(),
            'performance' => [],
            'poll_count' => 0,
            'analysis_poll_ms_total' => 0,
        ];
        return $extra === null ? $job : array_merge($job, $extra);
    };

    $tokens = [];
    for ($index = 0; $index < 5; $index++) {
        $source = $makeSource('user-seven-' . $index . '.bin', 'user-seven-file-' . $index);
        $tokens[] = $create->invoke(null, $makeJob($source, 7, 'staged-' . $index . '.tmp'), $source);
    }

    $sixthSource = $makeSource('user-seven-sixth.bin', 'user-seven-sixth-file');
    $sixthBeforeReclaim = $create->invoke(null, $makeJob($sixthSource, 7, 'staged-sixth.tmp'), $sixthSource);

    // A saved terminal record and a remotely completed approval cache both
    // stop consuming slots, even if their original browser has not polled again.
    $terminalJob = is_string($tokens[0]) ? $read->invoke(null, $tokens[0]) : null;
    if (is_array($terminalJob)) {
        $terminalJob['completed_result'] = [
            'status' => 'clean',
            'sha256' => $terminalJob['sha256'],
            'malicious' => 0,
            'suspicious' => 0,
            'total' => 80,
        ];
        $terminalSaved = $write->invoke(null, $tokens[0], $terminalJob);
    } else {
        $terminalSaved = false;
    }

    $remoteCompletedJob = is_string($tokens[1]) ? $read->invoke(null, $tokens[1]) : null;
    if (is_array($remoteCompletedJob)) {
        $storeApproved->invoke(null, [
            'status' => 'clean',
            'sha256' => $remoteCompletedJob['sha256'],
            'malicious' => 0,
            'suspicious' => 0,
            'total' => 80,
        ], 'test-api-key');
    }
    $afterCachedCompletionSource = $makeSource('user-seven-after-cache.bin', 'user-seven-after-cache');
    $afterCachedCompletion = $create->invoke(
        null,
        $makeJob($afterCachedCompletionSource, 7, 'staged-after-cache.tmp'),
        $afterCachedCompletionSource
    );

    // A stale browser heartbeat is reclaimed on the next authenticated Start.
    $idleJob = is_string($tokens[2]) ? $read->invoke(null, $tokens[2]) : null;
    if (is_array($idleJob)) {
        $idleJob['last_activity_at'] = time() - $idleTtl - 60;
        // writeJob() deliberately keeps activity timestamps monotonic, so seed
        // this stale persisted fixture directly to model an abandoned browser.
        $idleJobPath = $base . '/securescan/virustotal-jobs/' . $tokens[2] . '.json';
        $idleJson = json_encode($idleJob, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        $idleSaved = @file_put_contents($idleJobPath, $idleJson, LOCK_EX) === strlen($idleJson);
    } else {
        $idleSaved = false;
    }
    $reservationSource = $makeSource('user-seven-reserved.bin', 'user-seven-reserved-file');
    $reservationHash = hash_file('sha256', $reservationSource);
    $reservation = $reserve->invoke(null, 7, $reservationHash, 'staged-reserved.tmp', 'tmp');
    $reservationToken = is_array($reservation) ? (string) ($reservation['reservation_token'] ?? '') : '';
    $reservationPath = $base . '/securescan/virustotal-jobs/.reservation-' . $reservationToken . '.json';
    $committedFromReservation = $reservationToken !== ''
        ? $create->invoke(null, $makeJob($reservationSource, 7, 'staged-reserved.tmp'), $reservationSource, $reservationToken)
        : null;

    // Four active jobs remain: a fifth reservation is accepted, and a sixth slot
    // (counting that reservation) is rejected until it is released or committed.
    $fifthSlot = $reserve->invoke(null, 7, hash('sha256', 'user-seven-fifth-slot'), 'staged-fifth-slot.tmp', 'tmp');
    $sixthSlot = $reserve->invoke(null, 7, hash('sha256', 'user-seven-sixth-slot'), 'staged-sixth-slot.tmp', 'tmp');
    $fifthToken = is_array($fifthSlot) ? (string) ($fifthSlot['reservation_token'] ?? '') : '';
    if ($fifthToken !== '') {
        $release->invoke(null, $fifthToken);
    }

    // Only the owner can reclaim/cancel a pending job.
    $otherSource = $makeSource('other-user.bin', 'other-user-file');
    $otherUser = $create->invoke(null, $makeJob($otherSource, 8, 'other-user.tmp'), $otherSource);
    $wrongOwnerCancel = is_string($otherUser) ? $cancelForUser->invoke(null, $otherUser, 7) : false;
    $otherOwnerStillExists = is_string($otherUser) && is_array($read->invoke(null, $otherUser));
    $ownerCancel = is_string($otherUser) ? $cancelForUser->invoke(null, $otherUser, 8) : false;
    $otherOwnerRemoved = is_string($otherUser) && !is_file($base . '/securescan/virustotal-jobs/' . $otherUser . '.json');

    $checks = [
        'first five pending jobs are accepted for one user' => count(array_filter($tokens, 'is_string')) === 5,
        'sixth pending job is rejected when all five jobs still need polling' => $sixthBeforeReclaim === null,
        'terminal completed result does not consume a pending slot' => $terminalSaved === true,
        'remote completed approval cache does not consume a pending slot' => is_array($remoteCompletedJob) && is_string($afterCachedCompletion),
        'abandoned pending job is reclaimed after the idle TTL' => $idleSaved === true
            && !is_file($base . '/securescan/virustotal-jobs/' . $tokens[2] . '.json')
            && !is_file($base . '/securescan/virustotal-jobs/' . $tokens[2] . '.bin'),
        'reservation is consumed inside successful job publication' => is_string($committedFromReservation)
            && !is_file($reservationPath),
        'a fifth in-flight reservation is accepted but a sixth is rejected' => is_array($fifthSlot) && $sixthSlot === null,
        'another user can create and keep an independent pending job' => is_string($otherUser) && $otherOwnerStillExists,
        'a different user cannot cancel another user job' => $wrongOwnerCancel === false && $otherOwnerStillExists,
        'the owner can cancel and release their own pending job' => $ownerCancel === true && $otherOwnerRemoved,
    ];

    foreach ($checks as $label => $passed) {
        fwrite($passed ? STDOUT : STDERR, ($passed ? 'PASS: ' : 'FAIL: ') . $label . PHP_EOL);
    }
    $failures = count(array_filter($checks, static fn(bool $passed): bool => !$passed));

    $removeTree = static function (string $path) use (&$removeTree): void {
        if (is_link($path) || is_file($path)) {
            @unlink($path);
            return;
        }
        if (!is_dir($path)) {
            return;
        }
        foreach (scandir($path) ?: [] as $entry) {
            if ($entry !== '.' && $entry !== '..') {
                $removeTree($path . DIRECTORY_SEPARATOR . $entry);
            }
        }
        @rmdir($path);
    };
    $removeTree($base);
    fwrite(STDOUT, sprintf("\n%d tests, %d failures\n", count($checks), $failures));
    exit($failures === 0 ? 0 : 1);
}
