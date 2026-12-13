# CloudDNS API

The CloudDNS API is netcup's newer DNS API, used for domains on the current DNS backend. The package
is `github.com/aellwein/netcup-dns-api/pkg/rest/v1`, and it talks to `https://api.netcup.com/v1`.

It needs only an API key, which is sent as a bearer token. There is no session, so there is nothing
to log out of. It is a separate client from the [legacy CCP API](legacy-api.md), and the two share
no code or state.

## Implemented endpoints

The client covers the CloudDNS API as documented in the [netcup API documentation](https://www.netcup.com/en/helpcenter/documentation/netcup-api).
The endpoints are:

* **Domains:** ``ListDomains``, ``GetDomains``, ``ResolveDomain``
* **ACME challenges:** ``GetAcmeChallenges``, ``GetAcmeChallenge``, ``AddAcmeChallenge``,
  ``DeleteAcmeChallenge``
* **Zone revisions:** ``ListRevisions``, ``CreateRevision``, ``GetRevision``, ``CommitRevision``,
  ``DeleteRevision``
* **Records:** ``ListRecords``, ``GetRecord``, ``CreateRecord``, ``DeleteRecord``
* **Change sets:** ``ApplyChangeSet``, ``ApplyRevisionChangeSet``
* **Meta:** ``GetRecordTypes``, ``GetOpenAPISpec``

```go
client := netcup.NewClient("myApiKey", nil)
```

Pass `nil` for the default settings. To use your own HTTP client, for example to set proxy or
timeout settings, pass `&netcup.ClientOptions{HTTPClient: myClient}`.

## Typical tasks

### Find the zone for a name

A zone can be delegated to a subzone, so the name `_acme-challenge.host.example.org` may belong
to `host.example.org` rather than `example.org`. `ResolveDomain` returns the zone with the longest
matching name:

```go
domain, err := client.ResolveDomain(ctx, "_acme-challenge.host.example.org")
```

### Add an ACME challenge record

```go
scope, err := netcup.AcmeScope("_acme-challenge.host.example.org", domain.Fqdn)
if err != nil {
	return err
}

// Adding is idempotent, so calling it again with the same value is safe.
_, err = client.AddAcmeChallenge(ctx, domain.Id, scope, digest)
```

### Remove it again

```go
err = client.DeleteAcmeChallenge(ctx, domain.Id, scope, digest)
if err != nil && !netcup.IsNotFound(err) {
	return err
}
```

A record that is already gone is not an error when you check with `IsNotFound`.

### Change records with a revision

Changes can be prepared in a revision and published with a commit. This lets you check the
result before it goes live:

```go
revision, err := client.CreateRevision(ctx, domain.Id)
if err != nil {
	return err
}

_, err = client.CreateRecord(ctx, domain.Id, revision.Identifier, netcup.RecordInput{
	Name: "www", Type: netcup.RecordTypeA, Rdata: "192.0.2.1", Ttl: 3600,
})
if err != nil {
	return err
}

// Publish the revision, or discard it with DeleteRevision.
_, err = client.CommitRevision(ctx, domain.Id, revision.Identifier)
```

### Apply several changes at once

A change set creates and deletes records in one call. With `AutoCommit` it is published right away:

```go
_, err := client.ApplyChangeSet(ctx, domain.Id, netcup.ChangeSet{
	AutoCommit: true,
	Create: []netcup.RecordInput{
		{Name: "www", Type: netcup.RecordTypeA, Rdata: "192.0.2.1", Ttl: 3600},
	},
})
```

## Keep the context

Every call takes a `context.Context`. Use it with a timeout or a cancellation, so a slow network
does not block your program:

```go
ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
defer cancel()
```

## After a change

A record that the API reports as deployed is not necessarily visible to DNS resolvers yet. A
change can take about a minute to reach all of netcup's nameservers. If your program needs the
change to be visible, check DNS, as described in [Troubleshooting](troubleshooting.md).

For failed calls, see [Handling errors](error-handling.md).

