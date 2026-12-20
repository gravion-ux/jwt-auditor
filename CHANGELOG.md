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
- `non-finite-json-number` check: flags non-finite numbers in the token
  header or payload, whether written as bare `NaN`, `Infinity` and
  `-Infinity` constants (not valid JSON per RFC 8259 §6, but accepted by
  some parsers) or as literals such as `1e400` that overflow to infinity,
  with the `examples/nan-exp.txt` example token. The finding names the
  offending claim paths (`exp`, `ctx.limits[1]`), including a value hidden
  behind a duplicate key. It lists at most 20 values and then says how
  many more there are, and shortens paths deeper than 16 levels, so a
  deeply nested or NaN-heavy payload keeps the report small. Severity is
  medium, and high when a top-level `exp`, `nbf` or `iat` is non-finite:
  every comparison with NaN is false and an infinite time is beyond any
  clock, so verifiers may never expire the token (and with `exp` = NaN
  the lifetime checks raise nothing at all). High means the default
  `--fail-on high` fails CI for such tokens, and it is decided from every
  value, not only the listed ones.
  Existing checks keep their ids and severities.

### Changed

- JSON output (`decode` and `audit --format json`) is now always strict
  RFC 8259 JSON: non-finite numbers taken from a token are printed as the
  strings `"NaN"`, `"Infinity"` and `"-Infinity"` instead of bare
  constants that strict parsers reject.

## [0.1.0] - 2026-11-20

### Added

- Initial release: offline JWT decoding and weakness checks
  (alg=none, empty signature, weak HMAC secrets, header/lifetime
  issues) with Markdown/JSON reports.
