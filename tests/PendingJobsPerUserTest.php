<?php

declare(strict_types=1);

namespace Glpi\Controller {
    abstract class AbstractController
    {
    }
}

namespace {
    $base = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'securescan-pending-cap-' . bin2hex(random_bytes(8));
    mkdir($base, 0700, true);
    define('GLPI_PLUGIN_DOC_DIR', $base);

    require_once __DIR__ . '/../src/Controller/VirusTotalScanController.php';

    use GlpiPlugin\Securescan\Controller\VirusTotalScanController;

    $create = new ReflectionMethod(VirusTotalScanController::class, 'createJob');
    $create->setAccessible(true);
    $sourceDir = $base . '/source';
    mkdir($sourceDir, 0700, true);
    $tokens = [];

    for ($index = 0; $index < 5; $index++) {
        $source = $sourceDir . '/source-' . $index . '.bin';
        file_put_contents($source, 'user-seven-file-' . $index);
        $tokens[] = $create->invoke(null, [
            'analysis_id' => 'analysis-' . $index,
            'sha256' => hash_file('sha256', $source),
            'filename' => 'staged-' . $index . '.tmp',
            'source' => 'tmp',
            'user_id' => 7,
            'created_at' => time(),
            'performance' => [],
            'poll_count' => 0,
            'analysis_poll_ms_total' => 0,
        ], $source);
    }

    $sixthSource = $sourceDir . '/source-sixth.bin';
    file_put_contents($sixthSource, 'user-seven-sixth-file');
    $sixth = $create->invoke(null, [
        'analysis_id' => 'analysis-sixth',
        'sha256' => hash_file('sha256', $sixthSource),
        'filename' => 'staged-sixth.tmp',
        'source' => 'tmp',
        'user_id' => 7,
        'created_at' => time(),
        'performance' => [],
        'poll_count' => 0,
        'analysis_poll_ms_total' => 0,
    ], $sixthSource);

    $otherSource = $sourceDir . '/other-user.bin';
    file_put_contents($otherSource, 'other-user-file');
    $otherUser = $create->invoke(null, [
        'analysis_id' => 'other-user-analysis',
        'sha256' => hash_file('sha256', $otherSource),
        'filename' => 'other-user.tmp',
        'source' => 'tmp',
        'user_id' => 8,
        'created_at' => time(),
        'performance' => [],
        'poll_count' => 0,
        'analysis_poll_ms_total' => 0,
    ], $otherSource);

    $reserve = new ReflectionMethod(VirusTotalScanController::class, 'reservePendingJobSlot');
    $reserve->setAccessible(true);
    $release = new ReflectionMethod(VirusTotalScanController::class, 'releasePendingJobSlot');
    $release->setAccessible(true);
    $reservations = [];
    for ($index = 0; $index < 5; $index++) {
        $reservations[] = $reserve->invoke(null, 9, hash('sha256', 'reserved-' . $index), 'reserved-' . $index . '.tmp', 'tmp');
    }
    $sixthReservation = $reserve->invoke(null, 9, hash('sha256', 'reserved-sixth'), 'reserved-sixth.tmp', 'tmp');
    foreach ($reservations as $reservation) {
        if (is_array($reservation) && isset($reservation['reservation_token'])) {
            $release->invoke(null, $reservation['reservation_token']);
        }
    }

    $checks = [
        'first five in-flight reservations are accepted for one user' => count(array_filter($reservations, 'is_array')) === 5,
        'sixth in-flight reservation is rejected before VirusTotal submission' => $sixthReservation === null,
        'first five pending jobs are accepted for one user' => count(array_filter($tokens, 'is_string')) === 5,
        'sixth concurrent pending job is rejected for the same user' => $sixth === null,
        'another user can still create a pending job' => is_string($otherUser),
    ];
    $failures = 0;
    foreach ($checks as $label => $passed) {
        fwrite($passed ? STDOUT : STDERR, ($passed ? 'PASS: ' : 'FAIL: ') . $label . PHP_EOL);
        if (!$passed) {
            $failures++;
        }
    }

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
