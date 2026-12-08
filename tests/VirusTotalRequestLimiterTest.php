<?php

declare(strict_types=1);

require_once __DIR__ . '/../src/VirusTotalRequestLimiter.php';

use GlpiPlugin\Securescan\VirusTotalRequestLimiter;

$checks = 0;
$failures = 0;
$check = static function (string $label, bool $condition) use (&$checks, &$failures): void {
    $checks++;
    if (!$condition) {
        $failures++;
        fwrite(STDERR, "FAIL: {$label}\n");
        return;
    }
    fwrite(STDOUT, "PASS: {$label}\n");
};

$base = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'securescan-limiter-' . bin2hex(random_bytes(8));
$now = 1_800_000_000;

// Per-user rate limits must not allow one account to consume the global window.
$a1 = VirusTotalRequestLimiter::reserve($base, true, $now, 101, 10, 100, 2, 10);
$a2 = VirusTotalRequestLimiter::reserve($base, true, $now + 1, 101, 10, 100, 2, 10);
$a3 = VirusTotalRequestLimiter::reserve($base, true, $now + 2, 101, 10, 100, 2, 10);
$other = VirusTotalRequestLimiter::reserve($base, true, $now + 3, 202, 10, 100, 2, 10);
$check('same user reaches per-minute cap while another user retains access',
    ($a1['allowed'] ?? false) && ($a2['allowed'] ?? false)
    && !($a3['allowed'] ?? true) && ($a3['error'] ?? '') === 'local_user_rate_limit'
    && ($other['allowed'] ?? false));

// Quota-exempt operations count against the rate windows, not the daily quota.
$exempt = VirusTotalRequestLimiter::reserve($base, false, $now + 4, 303, 10, 100, 2, 10);
$check('quota-exempt requests are rate-limited but do not consume the daily quota', ($exempt['allowed'] ?? false) === true);

$statePath = $base . DIRECTORY_SEPARATOR . 'virustotal-quota.json';
$state = json_decode((string) file_get_contents($statePath), true);
$dailyCount = is_array($state) ? count(array_filter($state['requests'] ?? [], static fn(array $row): bool => ($row['quota'] ?? false) === true)) : -1;
$check('daily accounting counts only quota-consuming requests', $dailyCount === 3);

// The daily per-user cap is independent of another user's allowance.
$daily = $base . '-daily';
$d1 = VirusTotalRequestLimiter::reserve($daily, true, $now, 10, 100, 10, 100, 2);
$d2 = VirusTotalRequestLimiter::reserve($daily, true, $now + 61, 10, 100, 10, 100, 2);
$d3 = VirusTotalRequestLimiter::reserve($daily, true, $now + 122, 10, 100, 10, 100, 2);
$dOther = VirusTotalRequestLimiter::reserve($daily, true, $now + 123, 11, 100, 10, 100, 2);
$check('per-user daily quota blocks only the exhausted account',
    ($d1['allowed'] ?? false) && ($d2['allowed'] ?? false)
    && !($d3['allowed'] ?? true) && ($d3['error'] ?? '') === 'local_user_daily_quota'
    && ($dOther['allowed'] ?? false));

// The global limits still win even when per-user limits are higher.
$global = $base . '-global';
$g1 = VirusTotalRequestLimiter::reserve($global, true, $now, 1, 3, 10, 3, 10);
$g2 = VirusTotalRequestLimiter::reserve($global, true, $now + 1, 2, 3, 10, 3, 10);
$g3 = VirusTotalRequestLimiter::reserve($global, true, $now + 2, 3, 3, 10, 3, 10);
$g4 = VirusTotalRequestLimiter::reserve($global, true, $now + 3, 4, 3, 10, 3, 10);
$check('global per-minute cap remains authoritative across all users',
    ($g1['allowed'] ?? false) && ($g2['allowed'] ?? false) && ($g3['allowed'] ?? false)
    && !($g4['allowed'] ?? true) && ($g4['error'] ?? '') === 'local_rate_limit');

// Upstream Retry-After blocks all users.
$deferredDir = $base . '-deferred';
VirusTotalRequestLimiter::defer($deferredDir, 45, $now);
$deferred = VirusTotalRequestLimiter::reserve($deferredDir, false, $now + 1, 999);
$check('upstream Retry-After is shared across users',
    !($deferred['allowed'] ?? true) && ($deferred['retry_after'] ?? 0) === 44);

// Version 2.0.0 stored request objects without user_id; preserve global and daily usage.
$legacyObjectDir = $base . '-legacy-objects';
mkdir($legacyObjectDir, 0700, true);
file_put_contents($legacyObjectDir . DIRECTORY_SEPARATOR . 'virustotal-quota.json', json_encode([
    'requests' => [
        ['time' => $now, 'quota' => true],
        ['time' => $now + 1, 'quota' => false],
    ],
    'blocked_until' => 0,
]));
$legacyObjectResult = VirusTotalRequestLimiter::reserve($legacyObjectDir, false, $now + 2, 88, 10, 10, 10, 10);
$legacyObjectState = json_decode((string) file_get_contents($legacyObjectDir . DIRECTORY_SEPARATOR . 'virustotal-quota.json'), true);
$check('2.0.0 structured quota state migrates while preserving old usage',
    ($legacyObjectResult['allowed'] ?? false)
    && ($legacyObjectState['requests'][0]['user_id'] ?? -1) === 0
    && ($legacyObjectState['requests'][1]['user_id'] ?? -1) === 0
    && count(array_filter($legacyObjectState['requests'] ?? [], static fn(array $row): bool => ($row['quota'] ?? false) === true)) === 1);

// Existing timestamp-list files remain globally counted when migrated.
$legacyDir = $base . '-legacy';
mkdir($legacyDir, 0700, true);
file_put_contents($legacyDir . DIRECTORY_SEPARATOR . 'virustotal-quota.json', json_encode([$now, $now + 1]));
$migrated = VirusTotalRequestLimiter::reserve($legacyDir, false, $now + 2, 77, 10, 10, 10, 10);
$migratedState = json_decode((string) file_get_contents($legacyDir . DIRECTORY_SEPARATOR . 'virustotal-quota.json'), true);
$check('legacy timestamp list migrates while retaining global usage',
    ($migrated['allowed'] ?? false) && is_array($migratedState)
    && count($migratedState['requests'] ?? []) === 3
    && ($migratedState['requests'][0]['user_id'] ?? -1) === 0);

// A malformed limiter file or inaccessible storage must fail closed.
$badDir = $base . '-bad';
mkdir($badDir, 0700, true);
file_put_contents($badDir . DIRECTORY_SEPARATOR . 'virustotal-quota.json', '{broken');
$bad = VirusTotalRequestLimiter::reserve($badDir, true, $now, 5);
$badRecordDir = $base . '-bad-record';
mkdir($badRecordDir, 0700, true);
file_put_contents($badRecordDir . DIRECTORY_SEPARATOR . 'virustotal-quota.json', json_encode([
    'requests' => [['time' => $now, 'quota' => true], 'invalid-record'],
    'blocked_until' => 0,
]));
$badRecord = VirusTotalRequestLimiter::reserve($badRecordDir, true, $now, 5);
$emptyDir = $base . '-empty';
mkdir($emptyDir, 0700, true);
file_put_contents($emptyDir . DIRECTORY_SEPARATOR . 'virustotal-quota.json', '');
$empty = VirusTotalRequestLimiter::reserve($emptyDir, true, $now, 5);
$missing = VirusTotalRequestLimiter::reserve('', true, $now, 5);
$check('malformed, empty and unavailable state fail closed',
    !($bad['allowed'] ?? true) && ($bad['error'] ?? '') === 'local_limiter_state_invalid'
    && !($badRecord['allowed'] ?? true) && ($badRecord['error'] ?? '') === 'local_limiter_state_invalid'
    && !($empty['allowed'] ?? true) && ($empty['error'] ?? '') === 'local_limiter_state_invalid'
    && !($missing['allowed'] ?? true) && ($missing['error'] ?? '') === 'local_limiter_unavailable');

// State files must be private.
$permissions = @fileperms($statePath);
$check('limiter state file uses owner-only permissions', is_int($permissions) && (($permissions & 0777) === 0600));

// Cleanup all test files and directories.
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
foreach ([$base, $daily, $global, $deferredDir, $legacyDir, $legacyObjectDir, $badDir, $badRecordDir, $emptyDir] as $dir) {
    $removeTree($dir);
}

fwrite(STDOUT, sprintf("\n%d tests, %d failures\n", $checks, $failures));
exit($failures === 0 ? 0 : 1);
