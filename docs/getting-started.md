# Getting started

This page shows how to add the library to a Go program and make a first call.

## Requirements

- A Go toolchain. The CI tests the library with the stable and the oldstable Go releases.
- A netcup account with API access enabled.

## Install

Add the module to your project:

```sh
go get github.com/aellwein/netcup-dns-api
```

The library has two packages, and you import the one that matches your API:

| Package        | Import path                                      | API                          |
| -------------- | ------------------------------------------------ | ---------------------------- |
| Legacy CCP API | `github.com/aellwein/netcup-dns-api/pkg/v1`      | Session login, the older API |
| CloudDNS API   | `github.com/aellwein/netcup-dns-api/pkg/rest/v1` | API key, the newer API       |

## First call: read a zone (legacy API)

```go
package main

import (
	"log"

	netcup "github.com/aellwein/netcup-dns-api/pkg/v1"
)

func main() {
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
}
```

Replace `12345`, `myApiKey`, and the password with your own values, and `example.org` with a
domain of your account. The session stays open until `Logout` is called, so always call it.

## First call: list domains (CloudDNS API)

```go
package main

import (
	"context"
	"log"

	netcup "github.com/aellwein/netcup-dns-api/pkg/rest/v1"
)

func main() {
	client := netcup.NewClient("myApiKey", nil)

	domains, _, err := client.ListDomains(context.Background(), nil)
	if err != nil {
		panic(err)
	}
	for _, d := range domains {
		log.Println("domain:", d.Fqdn)
	}
}
```

The CloudDNS client needs no login and no logout. Pass a `context.Context` to every call, so you can
cancel a call that takes too long.

## Next steps

- Use the CloudDNS client for ACME challenges and records: [CloudDNS API](cloud-dns-api.md).
- When a call returns an error that you expect, read [Handling errors](error-handling.md).


