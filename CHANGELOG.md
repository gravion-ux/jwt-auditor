# Changelog

All notable changes to jwt-auditor are documented here. This project
follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed

- Duplicate JSON key tracking no longer does a linear scan of all previously seen duplicates for every repeated key (quadratic time on payloads with many duplicates); a companion `set` now tracks seen duplicate names in O(1) while preserving first-seen order.

## [1.0.1] - 2026-12-21

### Fixed

- `jwt_auditor.__version__` was still `0.1.0` while the package version was `1.0.0`, so the CLI `--version` output and report version were wrong. Both now report `1.0.1`.
- Changelog sections reordered newest-first; the Unreleased section sat below the 0.1.2 entry.

### Added

- Case-study documentation and support policy.

## [0.1.2] - 2026-11-29

### Added

- Lint gate in CI, Makefile (`test`/`lint` targets), pull-request
  template, and an FAQ/troubleshooting section in the README.

## [0.1.0] - 2026-11-20

### Added

- Initial release: offline JWT decoding and weakness checks
  (alg=none, empty signature, weak HMAC secrets, header/lifetime
  issues) with Markdown/JSON reports.
