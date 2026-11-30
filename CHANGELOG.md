# Changelog

Format loosely follows [Keep a Changelog](https://keepachangelog.com/). Dates are when the work
landed in this repository, not an upstream release date.

## [Unreleased]

### Added
- Renamed system utility detection (MITRE T1036.003): a signed Windows binary running under a
  different on-disk name than the one baked into its own version resource.
- A handful of persistence registry locations that were gaps against a MITRE sub-technique review:
  LSA `Extensions` (T1547.008), print processors outside the spooler folder (T1547.012),
  non-standard Windows Time providers (T1547.003), the legacy `RunServicesOnce` key, custom shim
  databases installed with `sdbinst.exe` (T1546.011), and Group Policy logon/logoff/startup/shutdown
  scripts mirrored into the registry (T1037.001).
- PowerShell profile scanning (T1546.013): machine-wide and per-user profiles, every host variant,
  checked against the same malicious-command signatures as the PowerShell history.
- Scheduled task trigger analysis: a non-Microsoft task combining SYSTEM rights, the highest run
  level and a boot/logon trigger is flagged even when its action looks ordinary.
- Project logo (shield + terminal mark), with a light/dark banner pair that follows GitHub's theme.
- `LICENSE` (PolyForm Noncommercial 1.0.0) and this changelog.

### Fixed
- `Get-BootConfig` recognised only the English/French `Yes`/`Oui` value from `bcdedit`'s localized
  output; it now recognises every affirmative Windows ships in-box, so `testsigning` and
  `nointegritychecks` are no longer missed on a non-English system.
- The project banner was unreadable on GitHub's dark theme; it now switches with the viewer's
  color scheme.

## [1.2.0] - 2026-11-23
Bilingual (EN/FR) HTML and JSON report, triage workflow (baseline comparison, allowlist,
triage marks, timeline, remediation worksheet, fleet dashboard via `Merge-Reports.ps1`), and
11 new detection areas.

## [1.0.0] - 2026-11-13
First version: read-only Windows triage script covering persistence mechanisms, Office/Windows
activator traces and common signs of compromise.
