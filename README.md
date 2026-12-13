![GitHub Workflow Status](https://img.shields.io/github/actions/workflow/status/aellwein/netcup-dns-api/go.yml?branch=main)
[![codecov](https://codecov.io/gh/aellwein/netcup-dns-api/graph/badge.svg?token=JWDZP4JX2P)](https://codecov.io/gh/aellwein/netcup-dns-api)
![GitHub](https://img.shields.io/github/license/aellwein/netcup-dns-api)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/aellwein/netcup-dns-api/badge)](https://scorecard.dev/viewer/?uri=github.com/aellwein/netcup-dns-api)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18110/badge)](https://www.bestpractices.dev/projects/18110)
[![GitHub release (latest SemVer)](https://img.shields.io/github/v/release/aellwein/netcup-dns-api)](https://github.com/aellwein/netcup-dns-api/releases/latest)

# netcup-dns-api

A Go library for the DNS APIs of [netcup](https://www.netcup.eu). netcup offers two DNS APIs, and
this library has one client for each. Pick the one that matches the DNS backend of your domain:

| API            | Package       | Authentication                         | Used for                           |
| -------------- | ------------- | -------------------------------------- | ---------------------------------- |
| Legacy CCP API | `pkg/v1`      | Customer number, API key, and password | Domains on the legacy DNS backend  |
| CloudDNS API   | `pkg/rest/v1` | API key as bearer token                | Domains on the current DNS backend |

The two clients share no code or state.

## What is implemented

- **Legacy CCP API** (`pkg/v1`): all six operations of the legacy API: `login`, `logout`,
  `infoDnsZone`, `infoDnsRecords`, `updateDnsZone`, and `updateDnsRecords`.
- **CloudDNS API** (`pkg/rest/v1`): the endpoints of the [netcup API documentation](https://www.netcup.com/en/helpcenter/documentation/netcup-api),
  covering domains, ACME challenges, zone revisions, records, and change sets.

The full list of methods for each API is in the documentation.

## Quick start

Read a zone with the legacy API:

```go
client := netcup.NewNetcupDnsClient(12345, "myApiKey", "mySecretApiPassword")

session, err := client.Login()
if err != nil {
	panic(err)
}
defer session.Logout()

zone, err := session.InfoDnsZone("example.org")
if err != nil {
	panic(err)
}
log.Println("DNS zone:", zone)
```

Find the zone for an ACME challenge with the CloudDNS API:

```go
client := netcup.NewClient("myApiKey", nil)
ctx := context.Background()

domain, err := client.ResolveDomain(ctx, "_acme-challenge.host.example.org")
```

## Documentation

The documentation is in [`docs/`](docs/README.md):

- [Getting started](docs/getting-started.md): install the library and make a first call.
- [Legacy CCP API](docs/legacy-api.md): sessions, operations, and options.
- [CloudDNS API](docs/cloud-dns-api.md): the endpoints, ACME challenges, revisions, and records.
- [Handling errors](docs/error-handling.md): telling a real failure from an expected answer.
- [Troubleshooting](docs/troubleshooting.md): common problems and what to check.
- [Verifying releases](docs/verifying-releases.md): checking the signatures of a release.
- [Development](docs/development.md): building and testing the library.

The [API reference](https://pkg.go.dev/github.com/aellwein/netcup-dns-api) is on pkg.go.dev. The
[changelog](CHANGELOG.md) lists the changes of each release.

## Contributing and security

- [Contributing](CONTRIBUTING.md): how to report a bug, and what a change needs before it is merged.
- [Security policy](SECURITY.md): how to report a vulnerability privately.

## License

[MIT License](LICENSE)

