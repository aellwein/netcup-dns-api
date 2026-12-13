# Handling errors

Not every error is a failure. The netcup API sometimes reports a status of `error` for an answer
you can work with, such as "no records found". Handle the two kinds differently.

## Legacy API: check the last response

Every call that fails with a status of `error` keeps the response in the session, so you can
look at it:

```go
records, err := session.InfoDnsRecords("example.org")
if err != nil {
	if session.LastResponse != nil &&
		session.LastResponse.Status == string(netcup.StatusError) &&
		session.LastResponse.StatusCode == 5029 {
		// The zone has no records yet. This is an answer, not a failure.
		records = nil
	} else {
		return fmt.Errorf("reading records: %w", err)
	}
}
```

Code `5029` means that the zone has no records. Other codes are real errors, and you should
return them.

## CloudDNS API: branch on the error

The CloudDNS client returns an `*APIError` that carries the HTTP status and the messages from the API.
Use the helper functions to check for the cases you care about:

```go
_, err := client.GetDomains(ctx, "example.org")
switch {
case err == nil:
	// found the domain
case netcup.IsAuthError(err):
	// the API key was rejected
case netcup.IsNotFound(err):
	// the domain is not in this account
default:
	return fmt.Errorf("looking up the domain: %w", err)
}
```

Check the code, not the HTTP status or the message text. An invalid API key comes back as HTTP 400
rather than 401, and the messages are generic enough to change over time. `netcup.HasCode(err,
"...")` checks a specific code.

To get the messages from the API, use `errors.As`:

```go
var apiErr *netcup.APIError
if errors.As(err, &apiErr) {
	log.Println("netcup reported:", apiErr.Errors)
}
```

## Deleting something that is already gone

When you clean up a record, a record that is already gone is not a failure. Check for it with
`IsNotFound` and ignore it:

```go
if err := client.DeleteAcmeChallenge(ctx, domain.Id, scope, digest); err != nil && !netcup.IsNotFound(err) {
	return err
}
```

## Retries

The library does not retry failed calls. If your program should retry, do it at the call site,
with a limit and a pause between attempts, and only for errors that may go away, such as network
errors or timeouts.
