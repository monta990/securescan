# Changelog

## 2.0.2 — Uninstall safety fix

### Fixed
- Abort uninstallation when GLPI document storage or any private path cannot be searched safely.
- Validate the ZIP archive's internal `securescan/` layout before manual extraction.
- Translate administrator-facing uninstall failure messages using the GLPI locale.
- Abort GLPI 11/12 plugin uninstallation with a visible exception when private storage cannot be completely removed.
- Include the exact failing filesystem path in the administrator-facing error.
- Keep SecureScan configuration and the encrypted VirusTotal API key until all private files and the storage root have been removed.
- Correct the uninstall regression test to assert that a symlinked storage root throws instead of returning false.

### Compatibility and testing
- Maintains the GLPI 11.0.7+ / GLPI 12.x and PHP 8.2+ declared compatibility targets.

## 2.0.1 — Security and reliability update

### Fixed

- Corrected uninstall cleanup for all VirusTotal private directories and temporary files; cleanup is completed before plugin configuration is deleted and never follows symlinks.
- Added the GLPI CSRF header to asynchronous preflight and changed state-mutating analysis polling from GET to POST.
- Added global and per-user VirusTotal minute/day quotas, with administrator-configurable global and per-user limits and fail-closed limiter storage behavior.
- Added a five-minute, API-key-scoped negative cache for VirusTotal `not_found` results when automatic sample submission is disabled.
- Added a per-user cap of five concurrent pending VirusTotal jobs, protected by a lock to prevent parallel requests racing past the limit.
- Aligned authenticated preflight with ticket/follow-up attachment workflows while leaving final target-item and Document authorization to GLPI's normal persistence path.
- Gated private-job cleanup on the VirusTotal engine being selected.
- Removed the unused duplicate VirusTotal test controller.
- Moved configuration CSS out of Twig and scoped layout rules to SecureScan.
- Replaced logged temporary basenames with one-way staged-name fingerprints.
- Corrected the configuration authorization comments and exposed all four locale catalogs in plugin metadata.

### Compatibility and testing

- Maintains the GLPI 11.0.7+ / GLPI 12.x and PHP 8.2+ declared compatibility targets.
- Adds regression coverage for per-user quotas, cleanup, CSRF, POST-only status polling, negative caching and pending-job caps.

## 2.0.0 — Final release


### Added
- VirusTotal API v3 as an alternative engine to ClamAV, with a single-engine selector.
- Asynchronous browser preflight for VirusTotal analyses; no PHP worker sleeps between analysis requests.
- User-bound pending jobs with private quarantine copies, SHA-256 verification, staged-file restoration and 24-hour cleanup.
- VirusTotal request-rate coordination across endpoints, daily quota accounting, and Retry-After handling.
- Sanitized performance diagnostics for hashing, report lookup, upload, polling, quarantine and staged-file restoration.
- Native GLPI history entries with validated VirusTotal report links.
- Portable CLI regression suites, PHP compatibility matrix, PSR-4 validation, XML and translation checks, and repeatable installer ZIP generation.

### Security
- Only a completed clean VirusTotal result or an explicitly verified ClamAV clean verdict allows the upload.
- Malicious, suspicious, pending, inconclusive, malformed, skipped, timed-out and unavailable results fail closed.
- The VirusTotal API key remains in GLPI secured configuration and is never exposed to the browser.
- Private job tokens are bound to the GLPI user; quarantine and restored file copies are checked against the expected SHA-256.
- ClamAV commands are executed without a shell and limited to supported executables.

### Compatibility
- GLPI 11.0.7+ / 12.x.
- PHP 8.2+.

## 1.0.3 — Previous stable release
- ClamAV-only scanning with strict scan-verdict validation.
