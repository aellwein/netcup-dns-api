# Changelog

All notable changes to this project are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the
project uses [Semantic Versioning](https://semver.org/). The entries are taken from the
commit history between the release tags. Releases before v1.0.7 have no GitHub release
assets, and v1.0.0 has a tag but no GitHub release.

## [Unreleased]

### Added

- Fuzz tests for the decoding of responses from the legacy CCP API and from the REST API.
- Signed releases: a release workflow builds a source archive and checksums with goreleaser,
  and signs the checksums with Sigstore.

### Changed

- The workflows default to read-only permissions, and the Go workflow no longer requests
  `pull-requests: write`.
- CodeQL analysis for Go and GitHub Actions, and a weekly Scorecard publication.
- Security policy (`SECURITY.md`) and code owners (`.github/CODEOWNERS`) added.

## [1.2.0] - 2026-12-07

### Added

- The remaining endpoints of the new netcup REST API (`pkg/rest/v1`), covering the full
  OpenAPI specification.

### Changed

- Build and test against the stable and the oldstable Go release, and run a nightly build to
  catch breakage from new Go releases.
- Use the latest Go minor version in the GitHub Actions.
- Bump the Go toolchain to 1.26.11.

## [1.1.0] - 2026-10-07

### Added

- Client for the new netcup REST API (`pkg/rest/v1`), with domains, ACME challenges, zone
  revisions, records, and change sets.
- Integration tests against the live netcup API.

### Fixed

- The zone walk for ACME challenges starts below labels that begin with an underscore.
- The release badge in the README.

## [1.0.9] - 2026-08-21

### Changed

- Bump Go to 1.25.10, `testify`, `codecov-action`, `actions/setup-go` and `actions/checkout`.
- Allow daily Dependabot updates and fix the Codecov badge.
- Remove the Go Report Card badge.

### Removed

- Support for Go 1.25, which is end of life.

## [1.0.8] - 2026-03-01

### Changed

- Update the license year.

### Removed

- Support for Go 1.24, which is end of life.

## [1.0.7] - 2025-08-15

### Changed

- Use Go 1.24.
- Fix a CodeQL complaint about the Go version.

## [1.0.6] - 2025-02-12

### Changed

- Update the license year and bump dependencies.

### Fixed

- CodeQL findings.

### Removed

- Support for Go 1.22, which is end of life.

## [1.0.5] - 2024-08-15

### Removed

- Support for Go 1.20 and Go 1.21, which are end of life.

## [1.0.4] - 2024-02-05

### Added

- Documentation of how to inspect the last response when an error occurs.
- `InfoDnsRecords` returns a pointer to an empty slice when there are no records.

### Fixed

- Error checking in `handleResponse` was inverted.

### Changed

- Build with Go 1.20, rename the default branch from `master` to `main`.
- Dependabot configuration, updated GitHub Actions, and Codecov token setup.

### Removed

- Support for Go 1.18 and Go 1.19, which are end of life.

## [1.0.3] - 2023-01-22

### Changed

- Build with Go 1.19, fix the URL in the shields badges, and update the license year.

### Removed

- Support for Go versions that are end of life.

## [1.0.2] - 2022-04-15

### Added

- Badges in the README and test coverage in the pipeline.

### Fixed

- Unmarshalling of the response in the error case.

## [1.0.1] - 2022-04-13

### Changed

- Support Go 1.16 and newer.

## [1.0.0] - 2022-04-12

### Added

- Initial implementation of the legacy netcup CCP DNS API: `login`, `logout`,
  `infoDnsZone`, `infoDnsRecords`, `updateDnsZone`, and `updateDnsRecords`.
- Unit tests, a Makefile, the Go module, a GitHub build action, a status badge, and a
  usage example in the README.
- MIT license.
