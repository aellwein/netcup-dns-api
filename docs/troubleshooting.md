# Troubleshooting

## The API key or password is rejected

- Check the customer number, API key, and API password for typos, and that there is no extra
  whitespace at the start or end.
- Check that API access is enabled for your account in the netcup control panel.
- For the CloudDNS API, check that the key has not been revoked or regenerated.

## A domain is not found

- Check the spelling of the domain, and that it belongs to the account you are using.
- For the CloudDNS API, use `ResolveDomain` with the full name of the record. It finds the zone that
  owns the name, which may be a subzone.

## A new record is not visible yet

The API can report a record as deployed before it is visible to DNS resolvers. A change can take
about a minute to reach all of netcup's nameservers, and not all of them at once.

Check the record with a DNS lookup against the public resolvers, rather than only trusting the
API status:

```sh
dig +short TXT _acme-challenge.host.example.org @1.1.1.1
```

If a certificate validation fails right after a challenge is created, wait a minute and check
again before you assume the record is wrong.

## The legacy API reports "no records"

An empty zone is reported as an error with code `5029`. This is an answer, not a failure. See
[Handling errors](error-handling.md).

## A call hangs

- Pass a context with a timeout, as shown in [CloudDNS API](cloud-dns-api.md).
- The default HTTP client of the CloudDNS client has a timeout. Check whether your network blocks
  `api.netcup.com`.

## Reporting a problem

Open an issue on GitHub, with the library version, the Go version, and the smallest code that
shows the problem. Remove the API key and password before you post anything. For security
problems, see `SECURITY.md` instead of opening a public issue.
