# Contributing

Thank you for your interest in netcup-dns-api. This page describes how to propose a change. The
[development guide](docs/development.md) covers building and testing in more detail.

## Reporting bugs and requesting features

Open an issue on GitHub. Include the library version, the Go version, and the smallest code that
shows the problem. Remove the API key and password before you post anything.

For security problems, do not open a public issue. Follow [SECURITY.md](SECURITY.md) instead.

## Requirements for a change

- **Format and vet the code.** Run `gofmt -w .` and `go vet ./...`. CI fails on unformatted code and
  on vet findings.
- **Add tests.** Every major new functionality comes with automated tests, and a change to a
  response decoder should extend the fuzz tests in `pkg/v1` or `pkg/rest/v1`.
- **Keep the tests passing.** Run `make all`, which builds, vets, and tests the code. CI also runs the
  race detector on the stable Go release.
- **Keep the scope small.** One pull request should contain one logical change.
- **Describe the change.** Write a short commit message that says what changed and why. Add an entry to
  [CHANGELOG.md](CHANGELOG.md) under "Unreleased" for any change that users will notice.

## Test policy

Major new functionality must come with automated tests in the same pull request. For a new API
method, add a test against a local test server, as the existing tests in `pkg/rest/v1` do. Do not
add tests that need a netcup account to run; the integration tests are the only exception, and they
are skipped unless the environment variables described in the development guide are set.

## Pull requests

1. Create a branch from `main`.
2. Make the change, with tests and a changelog entry where needed.
3. Open a pull request against `main`.
4. The code owner (see [CODEOWNERS](.github/CODEOWNERS)) reviews the pull request. All required
   checks must pass before it is merged.

## Licensing

By contributing, you agree that your contribution is released under the [MIT License](LICENSE).
