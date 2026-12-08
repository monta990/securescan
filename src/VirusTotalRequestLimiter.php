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
        if ($path === null) {
            return self::denied('local_limiter_unavailable');
        }
        $lock = self::acquireStateLock($path);
        if ($lock === false) {
            return self::denied('local_limiter_lock_failed');
        }

        try {
            if (!self::recoverStatePath($path)) {
                return self::denied('local_limiter_unavailable');
            }
            if (!file_exists($path) && !self::writeState($path, ['requests' => [], 'blocked_until' => 0])) {
                return self::denied('local_limiter_write_failed');
            }
            $state = self::readState($path, $now);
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
                static fn(array $entry): bool => $entry['time'] > ($now - 60)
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
                static fn(array $entry): bool => $entry['user_id'] === $userId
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
                static fn(array $entry): bool => $entry['quota'] && $entry['time'] > ($now - 86400)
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
                static fn(array $entry): bool => $entry['user_id'] === $userId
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
            if (!self::writeState($path, $state)) {
                return self::denied('local_limiter_write_failed');
            }

            return ['allowed' => true];
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    /** Pause all outbound calls after VirusTotal returns HTTP 429. */
    public static function defer(string $directory, int $seconds, ?int $now = null): void
    {
        $now ??= time();
        $seconds = max(1, min(self::MAX_DEFER_SECONDS, $seconds));
        $path = self::statePath($directory);
        if ($path === null) {
            return;
        }
        $lock = self::acquireStateLock($path);
        if ($lock === false) {
            return;
        }

        try {
            if (!self::recoverStatePath($path)) {
                return;
            }
            $state = self::readState($path, $now);
            if ($state === null) {
                return;
            }
            $state['blocked_until'] = max((int) ($state['blocked_until'] ?? 0), $now + $seconds);
            self::writeState($path, $state);
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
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
        if (!is_dir($directory) && !@mkdir($directory, 0o700, true) && !is_dir($directory)) {
            return null;
        }
        if (self::isSymbolicLink($directory)) {
            return null;
        }
        @chmod($directory, 0o700);
        $canonicalDirectory = realpath($directory);
        if (!is_string($canonicalDirectory)) {
            return null;
        }

        $path = $canonicalDirectory . DIRECTORY_SEPARATOR . self::STATE_FILENAME;
        return is_link($path) || (file_exists($path) && !is_file($path)) ? null : $path;
    }

    /**
     * Re-check a path for a symbolic link after filesystem operations.
     */
    private static function isSymbolicLink(string $path): bool
    {
        return is_link($path);
    }

    /** Acquire a stable lock path that is never renamed with the JSON ledger. */
    private static function acquireStateLock(string $path)
    {
        $lockPath = $path . '.lock';
        if (is_link($lockPath)) {
            return false;
        }
        $handle = @fopen($lockPath, 'c');
        if ($handle === false || self::isSymbolicLink($lockPath)) {
            if (is_resource($handle)) {
                fclose($handle);
            }
            return false;
        }
        @chmod($lockPath, 0o600);
        if (!flock($handle, LOCK_EX)) {
            fclose($handle);
            return false;
        }
        return $handle;
    }

    /** Recover a crash between moving the old ledger and publishing its replacement. */
    private static function recoverStatePath(string $path): bool
    {
        $backup = $path . '.bak';
        if (is_link($path) || is_link($backup)) {
            return false;
        }
        if (!file_exists($path) && is_file($backup)) {
            if (!@rename($backup, $path)) {
                return false;
            }
        } elseif (is_file($path) && is_file($backup)) {
            @unlink($backup);
        }
        return !is_link($path) && (!file_exists($path) || is_file($path));
    }

    /**
     * @return array{requests:array<int,array{time:int,quota:bool,user_id:int}>,blocked_until:int}|null
     */
    private static function readState(string $path, int $now): ?array
    {
        if (!file_exists($path)) {
            return ['requests' => [], 'blocked_until' => 0];
        }
        if (is_link($path) || !is_file($path) || !is_readable($path)) {
            return null;
        }
        $contents = @file_get_contents($path);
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
     * Atomically publish a complete replacement while the stable sidecar lock is held.
     * The prior valid ledger is recoverable if the process stops mid-replacement.
     *
     * @param array{requests:array<int,array{time:int,quota:bool,user_id:int}>,blocked_until:int} $state
     */
    private static function writeState(string $path, array $state): bool
    {
        try {
            $json = json_encode($state, JSON_THROW_ON_ERROR);
            if (strlen($json) > self::MAX_STATE_BYTES) {
                return false;
            }
            $temporary = $path . '.' . bin2hex(random_bytes(8)) . '.tmp';
            $backup = $path . '.bak';
            if (is_link($path) || is_link($backup)) {
                return false;
            }
            $handle = @fopen($temporary, 'x');
            if ($handle === false) {
                return false;
            }
            @chmod($temporary, 0o600);
            $offset = 0;
            $length = strlen($json);
            while ($offset < $length) {
                $written = fwrite($handle, substr($json, $offset));
                if (!is_int($written) || $written <= 0) {
                    fclose($handle);
                    @unlink($temporary);
                    return false;
                }
                $offset += $written;
            }
            $flushed = fflush($handle);
            $synced = !function_exists('fsync') || @fsync($handle);
            fclose($handle);
            if (!$flushed || !$synced || $offset !== $length) {
                @unlink($temporary);
                return false;
            }

            if (is_file($path)) {
                // The stable .lock file remains held across both renames.
                if (!@rename($path, $backup)) {
                    @unlink($temporary);
                    return false;
                }
                if (!@rename($temporary, $path)) {
                    @rename($backup, $path);
                    @unlink($temporary);
                    return false;
                }
                @unlink($backup);
            } elseif (!@rename($temporary, $path)) {
                @unlink($temporary);
                return false;
            }
            @chmod($path, 0o600);
            return true;
        } catch (\Throwable) {
            if (isset($temporary) && is_file($temporary)) {
                @unlink($temporary);
            }
            if (isset($backup) && !file_exists($path) && is_file($backup) && !is_link($backup)) {
                @rename($backup, $path);
            }
            return false;
        }
    }

}
