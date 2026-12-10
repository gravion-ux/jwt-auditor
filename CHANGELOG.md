# Changelog

All notable changes to jwt-auditor are documented here. This project
follows [Semantic Versioning](https://semver.org/).

## [0.1.2] - 2026-11-29

### Added

- Lint gate in CI, Makefile (`test`/`lint` targets), pull-request
  template, and an FAQ/troubleshooting section in the README.

## [Unreleased]

### Added

- Case-study documentation and support policy.
- `non-finite-json-number` check: flags bare `NaN`, `Infinity` and
  `-Infinity` constants in the token header or payload (not valid JSON
  per RFC 8259 §6, but accepted by some parsers), with the
  `examples/nan-exp.txt` example token.

## [0.1.0] - 2026-11-20

### Added

- Initial release: offline JWT decoding and weakness checks
  (alg=none, empty signature, weak HMAC secrets, header/lifetime
  issues) with Markdown/JSON reports.
