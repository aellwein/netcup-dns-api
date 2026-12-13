# Development

This page is for people who want to change the library or run its tests.

## Build and test

The repository has a Makefile with the common steps:

```sh
make all      # build, vet, and test
make test     # run the tests only
```

The tests do not need network access or a netcup account. The integration tests in
`pkg/rest/v1` run against the live API. They are skipped unless you set the environment variables
`NETCUP_API_KEY` and `NETCUP_TEST_DOMAIN`, so do not put credentials into the repository.

## Fuzz tests

The decoding of responses is covered by fuzz tests in `pkg/v1` and `pkg/rest/v1`. Each fuzz test
runs its seed inputs during a normal `go test`. To explore more inputs, run one of them for a
while:

```sh
go test -run='^$' -fuzz='^FuzzRestResponse$' -fuzztime=60s ./pkg/rest/v1
```

If the fuzzer finds an input that makes the decoder panic, it stores the input under `testdata/`.
Fix the code, and keep the stored input as a regression test.

## Continuous integration

The GitHub workflows run the tests on the stable and the oldstable Go release, and run a nightly
build to catch breakage from new Go releases. CodeQL analyses Go and the workflows themselves.

## Making a change

1. Create a branch from `main`.
2. Make the change, and add or update tests for it.
3. Run `make all` before you push.
4. Open a pull request. Every pull request needs an approval from the code owner, and the
   checks must pass.

Keep the commit messages short, and describe what changed and why. The [CHANGELOG](../CHANGELOG.md)
is written from the commit history between the releases.

## Releasing

A release is a tag with a version, for example `v1.3.0`. Pushing the tag starts the release
workflow, which creates a draft GitHub release with the source archive and checksums, and signs
the checksums. Review the draft, add the release notes, and publish it. See
[Verifying releases](verifying-releases.md) for what users can check.
