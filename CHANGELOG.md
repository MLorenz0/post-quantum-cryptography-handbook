# Changelog

## [Unreleased]

### Added

- Two-volume handbook covering PQC theory and practical implementation.
- Laboratory examples A.1–A.10, benchmark scripts and reference results.
- Repository documentation, citation metadata and licensing notices.
- Ignore rules for generated cryptographic material and local artifacts.

### Fixed during pre-release validation

- Documented the need for a separate PQ-capable OpenSSL 3.5 installation for A.8.
- Addressed import-time execution in the TLS negotiation test module by placing scenario execution under a main guard.
- Added `SO_REUSEADDR` to the TLS port availability check to support repeated local test scenarios.

## Planned initial release: 1.0.0

The release date and tag will be recorded after the clean-clone and publication checks are complete.
