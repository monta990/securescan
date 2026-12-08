# SecureScan 2.0.1 — Local security remediation handoff

## Baseline and scope

- Project: `monta990/securescan`
- Baseline branch: `main`
- Baseline commit: `cb9edf39012ee1562431e04de03fad654afc2e8d`
- Local release version: `2.0.1`
- Supported metadata target: GLPI 11.0.7+ / GLPI 12.x; PHP 8.2+
- Scope: local-only remediation. No remote branch, commit, tag, release, pull request, or repository file was modified.

The local working tree was based on the official installable archive generated from the baseline commit. The source bundle adds a local development harness, regression tests, packaging scripts, and CI workflow. It does not contain Git history or `.git` metadata.

## Security and reliability changes

1. **Uninstall safety** — private storage is removed before plugin configuration; recursive cleanup removes pending, approved, job, negative-cache, quota, and version-cache files; symlinks are unlinked rather than traversed; a symlinked private root aborts cleanup without touching external data.
2. **CSRF and HTTP semantics** — preflight sends `X-Glpi-Csrf-Token` while retaining `X-Requested-With`; the state-changing analysis-status endpoint now accepts POST only, and the browser uses POST for polling.
3. **VirusTotal fairness and availability** — the quota ledger enforces shared global and per-user request-rate/daily limits, stores the user ID, retains legacy 2.0.0 state compatibility, and denies calls when state storage is invalid/unavailable. Quota values can be configured for the active subscription. The default local ceilings are 4 global requests/minute, 500 global quota-consuming requests/day, 3 per-user requests/minute, and 100 per-user quota-consuming requests/day.
4. **Negative lookup cache** — unknown hashes and files too large for automatic submission are cached for five minutes per hash/API-key fingerprint to prevent repeated lookups from burning the same quota. Cache housekeeping removes expired items and caps retained entries.
5. **Pending-job abuse protection** — each user can hold at most five active VirusTotal jobs. Creation/counting is serialized with a private lock, and deduplication remains scoped to the user and file hash.
6. **Attachment compatibility** — preflight requires an authenticated GLPI session rather than global Document CREATE/UPDATE, which can reject ticket/follow-up attachment profiles. The staged-file resolver remains restricted to GLPI's temp/upload directories and normal GLPI target-item/Document persistence authorization remains the final storage gate.
7. **Maintenance and code quality** — abandoned jobs are cleaned only when VirusTotal is selected; the unused duplicate VirusTotal test controller was removed; inaccurate authorization comments were corrected; configuration CSS moved out of Twig; log records no longer expose staged basenames and use one-way fingerprints.
8. **Release metadata and translations** — bumped only the patch version to 2.0.1, synchronized `setup.php`/`plugin.xml`, and added/compiled labels for the four declared catalogs: en_GB, es_MX, fr_FR, and pt_BR.

## Local validation

Run from the plugin root:

```bash
python3 -m pip install 'Babel==2.18.0'
bash tools/run-cli-tests.sh 8.4
bash scripts/package.sh ./dist
```

The regression runner checks PHP syntax, gettext catalog consistency/compilation, release XML metadata, limiter quota behavior, legacy-state migrations, fail-closed storage, uninstall cleanup and symlink safety, CSRF/POST routing invariants, negative-cache behavior, pending-job caps, source PSR-4 layout, forbidden shell/eval patterns, and JavaScript syntax.

The GitHub Actions workflow is configured for PHP 8.2, 8.3, 8.4, 8.5, and 8.6, with Node.js 24, and creates a versioned installation artifact after the matrix succeeds.

## Deployment notes

1. Back up GLPI and the existing plugin-private directory before upgrading.
2. Upload `securescan-2.0.1.zip` through **Setup → Plugins → Upload a plugin**.
3. Verify the selected scan engine and run **Test selected engine**.
4. Review the global/per-user VirusTotal limits under the plugin configuration; the local values should match the external subscription, while VirusTotal's own limits remain authoritative.
5. Run clean/infected test uploads in a controlled GLPI 11 and GLPI 12 staging instance before enabling production uploads.

The new quota settings are added by the plugin install/upgrade hook when missing. The existing quota ledger is migrated conservatively so global/daily usage recorded by 2.0.0 is retained.

## Validation limitations

The local PHP runtime available in this environment was PHP 8.4.24 and Node.js 22.16.0. The modified tree was executed locally on PHP 8.4; the PHP 8.2/8.3/8.5/8.6 matrix is configured in CI but has not been executed against these local modifications. No live GLPI 11/12 instance or real VirusTotal API was available in this local test run, so route discovery, GLPI profile behavior, live CSRF middleware behavior, and end-to-end uploads must still be exercised in staging.
