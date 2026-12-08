<?php

/**
 * SecureScan VirusTotal API request and quota limiter.
 *
 * All outbound API calls share the global plan limits and also have per-user
 * limits, so one GLPI account cannot consume the complete instance budget.
 *
 * Copyright (C) 2026 Edwin Elias Alvarez
 * Licensed under GPLv3+.
 */

namespace GlpiPlugin\Securescan;

/** Coordinates global and per-user VirusTotal request-rate and quota accounting. */
final class VirusTotalRequestLimiter
{
    private const STATE_FILENAME = 'virustotal-quota.json';
    public const DEFAULT_GLOBAL_REQUESTS_PER_MINUTE = 4;
    public const DEFAULT_GLOBAL_REQUESTS_PER_DAY = 500;
    public const DEFAULT_USER_REQUESTS_PER_MINUTE = 3;
    public const DEFAULT_USER_REQUESTS_PER_DAY = 100;
    private const MAX_DEFER_SECONDS = 86400;
    private const MAX_STATE_BYTES = 16777216;

    /**
     * Reserve one API request slot.
     *
     * $now intentionally remains the third argument for compatibility with the
     * previous public helper and its deterministic CLI regression tests.
     *
     * @return array{allowed:bool,error?:string,retry_after?:int}
     */
    public static function reserve(
        string $directory,
        bool $consumeDailyQuota,
        ?int $now = null,
        int $userId = 0,
        int $globalPerMinute = self::DEFAULT_GLOBAL_REQUESTS_PER_MINUTE,
        int $globalPerDay = self::DEFAULT_GLOBAL_REQUESTS_PER_DAY,
        int $userPerMinute = self::DEFAULT_USER_REQUESTS_PER_MINUTE,
        int $userPerDay = self::DEFAULT_USER_REQUESTS_PER_DAY
    ): array {
        $now ??= time();
        $globalPerMinute = max(1, min(100000, $globalPerMinute));
        $globalPerDay = max(1, min(10000000, $globalPerDay));
        $userPerMinute = max(1, min($globalPerMinute, $userPerMinute));
        $userPerDay = max(1, min($globalPerDay, $userPerDay));
        $userId = max(0, $userId);

        $path = self::statePath($directory);
        if ($path === null || is_link($path)) {
            return self::denied('local_limiter_unavailable');
        }

        $handle = @fopen($path, 'c+');
        if ($handle === false || is_link($path)) {
            if (is_resource($handle)) {
                fclose($handle);
            }
            return self::denied('local_limiter_unavailable');
        }

        $locked = false;
        try {
            if (!flock($handle, LOCK_EX)) {
                return self::denied('local_limiter_lock_failed');
            }
            $locked = true;

            $state = self::readState($handle, $now);
            if ($state === null) {
                return self::denied('local_limiter_state_invalid');
            }

            $blockedUntil = max(0, (int) ($state['blocked_until'] ?? 0));
            if ($blockedUntil > $now) {
                return [
                    'allowed' => false,
                    'error' => 'local_rate_limit',
                    'retry_after' => max(1, $blockedUntil - $now),
                ];
            }

            $minuteRequests = array_values(array_filter(
                $state['requests'],
                static fn (array $entry): bool => $entry['time'] > ($now - 60)
            ));
            if (count($minuteRequests) >= $globalPerMinute) {
                return [
                    'allowed' => false,
                    'error' => 'local_rate_limit',
                    'retry_after' => self::retryAfter($minuteRequests, $now, 60),
                ];
            }

            $userMinuteRequests = array_values(array_filter(
                $minuteRequests,
                static fn (array $entry): bool => $entry['user_id'] === $userId
            ));
            if (count($userMinuteRequests) >= $userPerMinute) {
                return [
                    'allowed' => false,
                    'error' => 'local_user_rate_limit',
                    'retry_after' => self::retryAfter($userMinuteRequests, $now, 60),
                ];
            }

            $dailyRequests = array_values(array_filter(
                $state['requests'],
                static fn (array $entry): bool => $entry['quota'] && $entry['time'] > ($now - 86400)
            ));
            if ($consumeDailyQuota && count($dailyRequests) >= $globalPerDay) {
                return [
                    'allowed' => false,
                    'error' => 'local_daily_quota',
                    'retry_after' => self::retryAfter($dailyRequests, $now, 86400),
                ];
            }

            $userDailyRequests = array_values(array_filter(
                $dailyRequests,
                static fn (array $entry): bool => $entry['user_id'] === $userId
            ));
            if ($consumeDailyQuota && count($userDailyRequests) >= $userPerDay) {
                return [
                    'allowed' => false,
                    'error' => 'local_user_daily_quota',
                    'retry_after' => self::retryAfter($userDailyRequests, $now, 86400),
                ];
            }

            $state['requests'][] = [
                'time' => $now,
                'quota' => $consumeDailyQuota,
                'user_id' => $userId,
            ];
            if (!self::writeState($handle, $state)) {
                return self::denied('local_limiter_write_failed');
            }

            return ['allowed' => true];
        } finally {
            if ($locked) {
                flock($handle, LOCK_UN);
            }
            fclose($handle);
        }
    }

    /** Pause all outbound calls after VirusTotal returns HTTP 429. */
    public static function defer(string $directory, int $seconds, ?int $now = null): void
    {
        $now ??= time();
        $seconds = max(1, min(self::MAX_DEFER_SECONDS, $seconds));
        $path = self::statePath($directory);
        if ($path === null || is_link($path)) {
            return;
        }

        $handle = @fopen($path, 'c+');
        if ($handle === false || is_link($path)) {
            if (is_resource($handle)) {
                fclose($handle);
            }
            return;
        }

        $locked = false;
        try {
            if (!flock($handle, LOCK_EX)) {
                return;
            }
            $locked = true;
            $state = self::readState($handle, $now);
            if ($state === null) {
                return;
            }
            $state['blocked_until'] = max((int) ($state['blocked_until'] ?? 0), $now + $seconds);
            self::writeState($handle, $state);
        } finally {
            if ($locked) {
                flock($handle, LOCK_UN);
            }
            fclose($handle);
        }
    }

    /** @return array{allowed:false,error:string,retry_after:int} */
    private static function denied(string $error): array
    {
        return ['allowed' => false, 'error' => $error, 'retry_after' => 60];
    }

    /** @param array<int,array{time:int,quota:bool,user_id:int}> $requests */
    private static function retryAfter(array $requests, int $now, int $window): int
    {
        if ($requests === []) {
            return 1;
        }
        $oldest = min(array_column($requests, 'time'));
        return max(1, $window - ($now - $oldest));
    }

    private static function statePath(string $directory): ?string
    {
        if ($directory === '' || str_contains($directory, "\0") || is_link($directory)) {
            return null;
        }
        if (!is_dir($directory) && !@mkdir($directory, 0700, true) && !is_dir($directory)) {
            return null;
        }
        if (is_link($directory)) {
            return null;
        }
        @chmod($directory, 0700);
        $canonicalDirectory = realpath($directory);
        if (!is_string($canonicalDirectory)) {
            return null;
        }

        $path = $canonicalDirectory . DIRECTORY_SEPARATOR . self::STATE_FILENAME;
        if (is_link($path)) {
            return null;
        }

        // Initialize a new state file before opening it for locking. A zero-byte
        // file is never interpreted as an empty quota ledger: it indicates an
        // interrupted/failed write and must fail closed on subsequent requests.
        if (!file_exists($path)) {
            $initializer = @fopen($path, 'x');
            if ($initializer !== false) {
                $initialState = '{"requests":[],"blocked_until":0}';
                $written = fwrite($initializer, $initialState);
                $flushed = fflush($initializer);
                fclose($initializer);
                @chmod($path, 0600);
                if ($written !== strlen($initialState) || !$flushed) {
                    return null;
                }
            }
        }
        return is_link($path) || !is_file($path) ? null : $path;
    }

    /**
     * @param resource $handle
     * @return array{requests:array<int,array{time:int,quota:bool,user_id:int}>,blocked_until:int}|null
     */
    private static function readState($handle, int $now): ?array
    {
        rewind($handle);
        $contents = stream_get_contents($handle);
        if (!is_string($contents) || strlen($contents) > self::MAX_STATE_BYTES || $contents === '') {
            return null;
        }

        $decoded = json_decode($contents, true);
        if (!is_array($decoded)) {
            return null;
        }

        // Migrate the previous timestamp-list format without losing global usage.
        if (!array_key_exists('requests', $decoded)) {
            $legacy = [];
            foreach ($decoded as $timestamp) {
                if (!is_int($timestamp) || $timestamp > ($now + 60)) {
                    return null;
                }
                if ($timestamp > ($now - 86400)) {
                    $legacy[] = ['time' => $timestamp, 'quota' => true, 'user_id' => 0];
                }
            }
            return ['requests' => $legacy, 'blocked_until' => 0];
        }
        if (!is_array($decoded['requests'])) {
            return null;
        }

        $blockedUntil = $decoded['blocked_until'] ?? 0;
        if (!is_int($blockedUntil) || $blockedUntil < 0) {
            return null;
        }

        $requests = [];
        foreach ($decoded['requests'] as $request) {
            if (!is_array($request)) {
                return null;
            }
            $timestamp = $request['time'] ?? null;
            $quota = $request['quota'] ?? null;
            $rawUserId = $request['user_id'] ?? 0; // 2.0.0 ledgers did not store a user key.
            if (!is_int($timestamp) || !is_bool($quota)
                || (!is_int($rawUserId) && !(is_string($rawUserId) && ctype_digit($rawUserId)))
                || $timestamp > ($now + 60)
            ) {
                return null;
            }
            if ($timestamp <= ($now - 86400) || (!$quota && $timestamp <= ($now - 60))) {
                continue;
            }
            $requests[] = [
                'time' => $timestamp,
                'quota' => $quota,
                'user_id' => max(0, (int) $rawUserId),
            ];
        }

        return [
            'requests' => $requests,
            'blocked_until' => $blockedUntil,
        ];
    }

    /**
     * @param resource $handle
     * @param array{requests:array<int,array{time:int,quota:bool,user_id:int}>,blocked_until:int} $state
     */
    private static function writeState($handle, array $state): bool
    {
        try {
            $json = json_encode($state, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return false;
        }
        rewind($handle);
        if (!ftruncate($handle, 0)) {
            return false;
        }
        $written = fwrite($handle, $json);
        if ($written !== strlen($json) || !fflush($handle)) {
            return false;
        }
        $metadata = stream_get_meta_data($handle);
        $path = $metadata['uri'] ?? null;
        if (is_string($path) && $path !== '') {
            @chmod($path, 0600);
        }
        return true;
    }
}
