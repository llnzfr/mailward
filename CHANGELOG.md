# Changelog

All notable changes to `mailward` are documented here. This project follows semantic versioning.

## [1.0.0] - 2026-12-29

### Added

- Offline TXT snapshot format (`domain` + `records`) with normalized names, validation and stable SHA-256 digest; no network access in the package.
- SPF parser and static checks for RFC 7208: version token, mechanisms, qualifiers, ip4/ip6 CIDR validation, a/mx/ptr CIDR suffixes, macros, redirect/exp modifiers and unknown mechanisms.
- Recursive lookup counting across snapshot include/redirect targets with cycle detection, lower-bound reporting for unresolved targets and the 10-lookup limit.
- DMARC parser with two profiles: `bis` (RFC 9989, May 2026: removes `pct`, adds `np`, `psd` and `t`) and `legacy` (RFC 7489).
- DKIM key record checks (RFC 6376, RFC 8301, RFC 8463) with pure-stdlib DER SubjectPublicKeyInfo parsing for RSA modulus bit length and Ed25519 key length.
- 53 stable rule IDs across SPF, DMARC and DKIM with title, RFC reference, explanation and fix hint.
- Text, JSON and Markdown reports, `--fail-on error|warning|info|none` exit codes, starter snapshot (`init`) and rule catalog (`rules`).
- Composite GitHub Action, CI workflow with Linux 3.11-3.14 and Windows 3.12, example snapshot and README research notes.

### Quality

- Automated tests for snapshots, SPF parsing and lookup counting, DMARC profiles, DER key parsing, engine ordering, report formats and CLI flows.
- Runtime dependency: Python 3.11+ standard library only.
- MIT license.
