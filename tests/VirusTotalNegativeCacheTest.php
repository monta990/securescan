<?php

declare(strict_types=1);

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
    $base = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'securescan-notfound-cache-' . bin2hex(random_bytes(8));
    mkdir($base, 0700, true);
    define('GLPI_PLUGIN_DOC_DIR', $base);
    require_once __DIR__ . '/../src/VirusTotal.php';

    use GlpiPlugin\Securescan\VirusTotal;

    $store = new ReflectionMethod(VirusTotal::class, 'storeNotFoundScan');
    $read = new ReflectionMethod(VirusTotal::class, 'readNotFoundScan');
    $cleanup = new ReflectionMethod(VirusTotal::class, 'cleanupNotFoundScans');
    $sha256 = hash('sha256', 'unknown test file');
    $apiKey = 'test-api-key';
    $result = [
        'status' => 'not_found',
        'sha256' => $sha256,
        'evidence' => 'hash_not_in_virustotal',
        'malicious' => 0,
        'suspicious' => 0,
        'total' => 0,
    ];
    $store->invoke(null, $result, $apiKey);
    $cached = $read->invoke(null, $sha256, $apiKey);
    $otherKey = $read->invoke(null, $sha256, 'different-api-key');

    $storeApproved = new ReflectionMethod(VirusTotal::class, 'storeApprovedScan');
    $readApproved = new ReflectionMethod(VirusTotal::class, 'readApprovedScan');
    $approvedA = hash('sha256', 'approved file A');
    $approvedB = hash('sha256', 'approved file B');
    $approvedResultA = ['status' => 'clean', 'sha256' => $approvedA, 'malicious' => 0, 'suspicious' => 0, 'total' => 80];
    $approvedResultB = ['status' => 'clean', 'sha256' => $approvedB, 'malicious' => 0, 'suspicious' => 0, 'total' => 80];
    $storeApproved->invoke(null, $approvedResultA, $apiKey);
    $approvedPathA = $base . '/securescan/virustotal-approved/' . $approvedA . '.json';
    if (is_file($approvedPathA)) {
        touch($approvedPathA, time() - 600);
    }
    $storeApproved->invoke(null, $approvedResultB, $apiKey);
    $approvedAStillValid = is_file($approvedPathA) && is_array($readApproved->invoke(null, $approvedA, $apiKey));

    $approvedFile = $base . '/approved-cache-hit.bin';
    file_put_contents($approvedFile, 'approved file A');
    $negativeFile = $base . '/negative-cache-hit.bin';
    file_put_contents($negativeFile, 'unknown test file');
    $approvedCacheHit = VirusTotal::hasCachedScan($approvedFile, true);
    $negativeCacheHitWithoutUpload = VirusTotal::hasCachedScan($negativeFile, false);
    $negativeCacheBypassedForAutoUpload = !VirusTotal::hasCachedScan($negativeFile, true);

    $checks = [
        'unknown file lookup is cached by hash and API-key fingerprint' => is_array($cached) && ($cached['status'] ?? '') === 'not_found',
        'negative cache is isolated between different VirusTotal API keys' => $otherKey === null,
        'storing a new approval does not expire another approval before its 15-minute TTL' => $approvedAStillValid,
        'approved cache hit is detected without a VirusTotal request' => $approvedCacheHit,
        'negative cache hit is detected when automatic upload is disabled' => $negativeCacheHitWithoutUpload,
        'negative cache is bypassed when automatic upload is enabled' => $negativeCacheBypassedForAutoUpload,
    ];

    $directory = $base . '/securescan/virustotal-not-found';
    $cachePath = $directory . DIRECTORY_SEPARATOR . $sha256 . '-' . VirusTotal::getTestedKeyHash($apiKey) . '.json';
    $record = json_decode((string) file_get_contents($cachePath), true);
    $record['created_at'] = time() - 600;
    file_put_contents($cachePath, json_encode($record));
    $expired = $read->invoke(null, $sha256, $apiKey);
    $checks['expired negative entries are rejected and removed'] = $expired === null && !file_exists($cachePath);

    $stale = $directory . '/stale.json';
    file_put_contents($stale, '{}');
    touch($stale, time() - 600);
    $cleanup->invoke(null, $directory);
    $checks['cache housekeeping removes expired filesystem entries'] = !file_exists($stale);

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
