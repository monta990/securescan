# SecureScan 2.0.2 — Uninstall safety remediation handoff

## Baseline and scope

- Repository: `monta990/securescan`
- Base branch: `main`
- Working branch: `fix/uninstall-abort-on-cleanup-failure`
- Release version: `2.0.2`
- Compatibility metadata: GLPI 11.0.7+ / GLPI 12.x; PHP 8.2+

## Security correction

GLPI 11 and GLPI 12 call the plugin uninstall hook but discard its return value before changing the plugin state to `NOTINSTALLED`. Returning `false` from the hook therefore does not cancel the core uninstall.

SecureScan 2.0.2 changes every uninstall cleanup failure to throw a `RuntimeException` containing the path that could not be cleaned. This interrupts the core uninstall sequence before GLPI updates the plugin state or invokes post-uninstall processing.

Private files are still removed before the plugin configuration. The encrypted VirusTotal API key and other SecureScan configuration rows are retained unless every private file and the private storage directory have been removed successfully. Symlinks are not followed; a symlinked root aborts with an explicit exception.

## Regression coverage

- Successful uninstall removes all private storage before deleting configuration.
- A symlink within plugin storage is unlinked without following its target.
- A symlinked storage root throws an exception, preserves external data, and leaves configuration intact.
- Failure messages include the affected storage path.

## Files changed

- `hook.php`: exception-based uninstall abort semantics and path-specific errors.
- `tests/UninstallCleanupTest.php`: regression checks for exception behavior.
- `setup.php`, `plugin.xml`: synchronized version 2.0.2 metadata and release download URL.
- `CHANGELOG.md`, `README.md`: release documentation.
- `HANDOFF.md`: remediation notes and validation expectations.

## Validation

GitHub Actions is configured to run:
- PHP 8.2, 8.3, 8.4, 8.5 and 8.6 CLI regression suites.
- GLPI 11 and GLPI 12-aware lint, Twig lint, PHPStan and Psalm checks.
- Node.js 24 syntax validation.
- Plugin metadata validation and installable ZIP build/integrity checks.

A passing CI run and a staging uninstall test on GLPI 11 and 12 are required before calling this remediation verified. No live production GLPI instance was available during the source change.
