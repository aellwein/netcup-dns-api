# Legacy CCP API

The legacy API is netcup's older DNS API. It is used for domains on the legacy DNS backend, and
the package is `github.com/aellwein/netcup-dns-api/pkg/v1`.

It works with a session: you log in with your customer number, API key, and API password, make
calls within the session, and log out when you are done.

## Implemented operations

The client talks to the legacy endpoint `https://ccp.netcup.net/run/webservice/servers/endpoint.php`.
All six operations of the legacy API are implemented:

| Method             | What it does                                                          |
| ------------------ | --------------------------------------------------------------------- |
| `Login`            | Opens a session and returns a `NetcupSession`.                        |
| `InfoDnsZone`      | Reads the zone of a domain: TTL, serial, and the other zone settings. |
| `InfoDnsRecords`   | Reads the records of a domain.                                        |
| `UpdateDnsZone`    | Changes the zone settings.                                            |
| `UpdateDnsRecords` | Adds, changes, or removes records.                                    |
| `Logout`           | Closes the session.                                                   |

## Typical flow

```go
client := netcup.NewNetcupDnsClient(customerNumber, apiKey, apiPassword)

session, err := client.Login()
if err != nil {
	return err
}
defer session.Logout()

records, err := session.InfoDnsRecords("example.org")
if err != nil {
	return err
}
```

## Clients with options

`NewNetcupDnsClientWithOptions` lets you set a request ID or change the endpoint. The endpoint
option is useful in tests, where you point the client at a local server:

```go
client := netcup.NewNetcupDnsClientWithOptions(customerNumber, apiKey, apiPassword,
	&netcup.NetcupDnsClientOptions{ClientRequestId: "my-service"})
```

## Sessions

- Log out when you are done. An open session is a live credential, so do not keep sessions
  around longer than you need them.
- Do not write the API password into source code. Read it from an environment variable or a
  secret store.

For failed calls, see [Handling errors](error-handling.md).

