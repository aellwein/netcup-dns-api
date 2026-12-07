package v1

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testRevision = "6f1c2a4e-1111-4222-8333-944455556666"
	testRecord   = "0a9b8c7d-1111-4222-8333-944455556666"

	revisionsURI = "/domain/1047093/dns/revision"
	revisionURI  = revisionsURI + "/" + testRevision
	recordsURI   = revisionURI + "/record"
	recordURI    = recordsURI + "/" + testRecord

	revisionJSON = `{"identifier": "` + testRevision + `", "createdAt": "2026-01-02T03:04:05+00:00",
	  "modifiedAt": "2026-01-02T03:05:00+00:00", "state": "draft", "serial": 2026010201}`
	recordJSON = `{"identifier": "` + testRecord + `", "name": "www", "type": "A",
	  "rdata": "192.0.2.1", "ttl": 3600, "immutable": false}`
	recordInputJSON = `{"name": "www", "type": "A", "rdata": "192.0.2.1", "ttl": 3600}`
)

var testRecordInput = RecordInput{Name: "www", Type: RecordTypeA, Rdata: "192.0.2.1", Ttl: 3600}

func success(result string) string {
	return `{"success": true, "errors": [], "messages": [], "meta": null, "result": ` + result + `}`
}

func assertTestRevision(t *testing.T, revision *Revision) {
	t.Helper()
	require.NotNil(t, revision)
	assert.Equal(t, testRevision, revision.Identifier)
	assert.Equal(t, "2026-01-02T03:04:05+00:00", revision.CreatedAt)
	assert.Equal(t, "2026-01-02T03:05:00+00:00", revision.ModifiedAt)
	assert.Equal(t, "draft", revision.State)
	require.NotNil(t, revision.Serial)
	assert.Equal(t, int64(2026010201), *revision.Serial)
}

func assertTestRecord(t *testing.T, record *Record) {
	t.Helper()
	require.NotNil(t, record)
	assert.Equal(t, testRecord, record.Identifier)
	assert.Equal(t, "www", record.Name)
	assert.Equal(t, RecordTypeA, record.Type)
	assert.Equal(t, "192.0.2.1", record.Rdata)
	require.NotNil(t, record.Ttl)
	assert.Equal(t, 3600, *record.Ttl)
	assert.False(t, record.Immutable)
}

func TestListDomainsWithoutOptions(t *testing.T) {
	ts := withTestServer(t, route{"GET", "/domain", 200, domainFoundBody, ""})
	defer ts.Close()

	domains, meta, err := testClient(ts.URL).ListDomains(context.Background(), nil)

	require.NoError(t, err)
	require.Len(t, domains, 1)
	require.NotNil(t, meta)
	require.NotNil(t, meta.Pagination)
	assert.Equal(t, 1, meta.Pagination.TotalEntries)
	assert.Zero(t, meta.Pagination.NextPage)
}

func TestListDomainsSendsAllOptions(t *testing.T) {
	ts := withTestServer(t, route{
		"GET", "/domain?direction=desc&domainId=1047093&field=fqdn&fqdn=example.com&page=2&perPage=10", 200,
		`{"success": true, "errors": [], "messages": [], "result": [],
		  "meta": {"sort": {"field": "fqdn", "direction": "desc"},
		    "pagination": {"page": 2, "perPage": 10, "totalEntries": 25, "previousPage": 1, "nextPage": 3, "lastPage": 3}}}`, "",
	})
	defer ts.Close()

	_, meta, err := testClient(ts.URL).ListDomains(context.Background(), &DomainListOptions{
		ListOptions: ListOptions{Field: DomainSortByFqdn, Direction: SortDescending, Page: 2, PerPage: 10},
		Fqdn:        "example.com",
		DomainId:    testDomain,
	})

	require.NoError(t, err)
	require.NotNil(t, meta)
	assert.Equal(t, &Sort{Field: "fqdn", Direction: SortDescending}, meta.Sort)
	assert.Equal(t, &Pagination{Page: 2, PerPage: 10, TotalEntries: 25, PreviousPage: 1, NextPage: 3, LastPage: 3}, meta.Pagination)
}

func TestGetRecordTypes(t *testing.T) {
	ts := withTestServer(t, route{"GET", "/dns/recordType", 200, success(`{"type": ["A", "TXT"]}`), ""})
	defer ts.Close()

	types, err := testClient(ts.URL).GetRecordTypes(context.Background())

	require.NoError(t, err)
	assert.Equal(t, []RecordType{RecordTypeA, RecordTypeTXT}, types)
}

func TestListRevisions(t *testing.T) {
	ts := withTestServer(t, route{"GET", revisionsURI, 200, success(`[` + revisionJSON + `]`), ""})
	defer ts.Close()

	revisions, meta, err := testClient(ts.URL).ListRevisions(context.Background(), testDomain, nil)

	require.NoError(t, err)
	assert.Nil(t, meta)
	require.Len(t, revisions, 1)
	assertTestRevision(t, &revisions[0])
}

func TestListRevisionsSendsOptions(t *testing.T) {
	ts := withTestServer(t, route{"GET", revisionsURI + "?direction=asc&field=createdAt&page=1&perPage=5", 200, success(`[]`), ""})
	defer ts.Close()

	_, _, err := testClient(ts.URL).ListRevisions(context.Background(), testDomain,
		&ListOptions{Field: "createdAt", Direction: SortAscending, Page: 1, PerPage: 5})

	assert.NoError(t, err)
}

// All operations answering with a single revision.
func TestRevisionOperations(t *testing.T) {
	changes := ChangeSet{
		AutoCommit: true,
		Create:     []RecordInput{testRecordInput},
		Delete:     []RecordInput{{Name: "@", Type: RecordTypeTXT, Rdata: "old", Ttl: 60}},
	}
	changesJSON := `{"autoCommit": true, "strict": false, "create": [` + recordInputJSON + `],
	  "delete": [{"name": "@", "type": "TXT", "rdata": "old", "ttl": 60}]}`
	ctx := context.Background()

	for _, tc := range []struct {
		name     string
		method   string
		path     string
		wantBody string
		call     func(*Client) (*Revision, error)
	}{
		{"create", "POST", revisionsURI, "", func(c *Client) (*Revision, error) {
			return c.CreateRevision(ctx, testDomain)
		}},
		{"get", "GET", revisionURI, "", func(c *Client) (*Revision, error) {
			return c.GetRevision(ctx, testDomain, testRevision)
		}},
		{"commit", "POST", revisionURI + "/commit", "", func(c *Client) (*Revision, error) {
			return c.CommitRevision(ctx, testDomain, testRevision)
		}},
		{"change set", "POST", "/domain/1047093/changeset", changesJSON, func(c *Client) (*Revision, error) {
			return c.ApplyChangeSet(ctx, testDomain, changes)
		}},
		{"revision change set", "POST", revisionURI + "/changeset", changesJSON, func(c *Client) (*Revision, error) {
			return c.ApplyRevisionChangeSet(ctx, testDomain, testRevision, changes)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts := withTestServer(t, route{tc.method, tc.path, 200, success(revisionJSON), tc.wantBody})
			defer ts.Close()

			revision, err := tc.call(testClient(ts.URL))

			require.NoError(t, err)
			assertTestRevision(t, revision)
		})
	}
}

// autoCommit and strict are required even when false, the lists may be omitted.
func TestEmptyChangeSetEncoding(t *testing.T) {
	encoded, err := json.Marshal(ChangeSet{})

	require.NoError(t, err)
	assert.JSONEq(t, `{"autoCommit": false, "strict": false}`, string(encoded))
}

func TestRejectedChangeSet(t *testing.T) {
	ts := withTestServer(t, route{"POST", "/domain/1047093/changeset", 422, validationErrorBody, ""})
	defer ts.Close()

	revision, err := testClient(ts.URL).ApplyChangeSet(context.Background(), testDomain, ChangeSet{Strict: true})

	assert.Nil(t, revision)
	var apiErr *APIError
	require.ErrorAs(t, err, &apiErr)
	assert.Equal(t, 422, apiErr.StatusCode)
	assert.True(t, apiErr.HasCode(CodeValidationError))
}

func TestListRecords(t *testing.T) {
	ts := withTestServer(t, route{"GET", recordsURI, 200, success(`[` + recordJSON + `,
	  {"identifier": "x", "name": "@", "type": "NS", "rdata": "ns.example.net.", "ttl": null, "immutable": true}]`), ""})
	defer ts.Close()

	records, _, err := testClient(ts.URL).ListRecords(context.Background(), testDomain, testRevision)

	require.NoError(t, err)
	require.Len(t, records, 2)
	assertTestRecord(t, &records[0])
	assert.Nil(t, records[1].Ttl)
	assert.True(t, records[1].Immutable)
}

func TestGetRecord(t *testing.T) {
	ts := withTestServer(t, route{"GET", recordURI, 200, success(recordJSON), ""})
	defer ts.Close()

	record, err := testClient(ts.URL).GetRecord(context.Background(), testDomain, testRevision, testRecord)

	require.NoError(t, err)
	assertTestRecord(t, record)
}

func TestCreateRecord(t *testing.T) {
	ts := withTestServer(t, route{"POST", recordsURI, 200, success(recordJSON), recordInputJSON})
	defer ts.Close()

	record, err := testClient(ts.URL).CreateRecord(context.Background(), testDomain, testRevision, testRecordInput)

	require.NoError(t, err)
	assertTestRecord(t, record)
}

// Unlike the ACME delete, these answer 200 with a null result.
func TestDeleteRecordAndRevision(t *testing.T) {
	ts := withTestServer(t,
		route{"DELETE", recordURI, 200, success(`null`), ""},
		route{"DELETE", revisionURI, 200, success(`null`), ""},
	)
	defer ts.Close()

	client := testClient(ts.URL)

	assert.NoError(t, client.DeleteRecord(context.Background(), testDomain, testRevision, testRecord))
	assert.NoError(t, client.DeleteRevision(context.Background(), testDomain, testRevision))
}

func TestFailedOperationsReturnTheError(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(authErrorBody))
	}))
	defer ts.Close()
	c := testClient(ts.URL)
	ctx := context.Background()

	revision, err := c.GetRevision(ctx, testDomain, testRevision)
	assert.Nil(t, revision)
	assert.True(t, IsAuthError(err))

	record, err := c.GetRecord(ctx, testDomain, testRevision, testRecord)
	assert.Nil(t, record)
	assert.True(t, IsAuthError(err))

	spec, err := c.GetOpenAPISpec(ctx)
	assert.Nil(t, spec)
	assert.True(t, IsAuthError(err))
}

func TestMismatchedResultIsReported(t *testing.T) {
	ts := withTestServer(t, route{"GET", revisionURI, 200, success(`[]`), ""})
	defer ts.Close()

	_, err := testClient(ts.URL).GetRevision(context.Background(), testDomain, testRevision)

	assert.ErrorContains(t, err, "unable to decode")
}

func TestIdentifiersArePathEscaped(t *testing.T) {
	ts := withTestServer(t, route{"GET", revisionsURI + "/a%2Fb/record/c%3Fd", 200, success(recordJSON), ""})
	defer ts.Close()

	_, err := testClient(ts.URL).GetRecord(context.Background(), testDomain, "a/b", "c?d")

	assert.NoError(t, err)
}

// The specification is served without the response envelope.
func TestGetOpenAPISpec(t *testing.T) {
	ts := withTestServer(t, route{"GET", "/openapi.json", 200, `{"openapi": "3.1.0"}`, ""})
	defer ts.Close()

	spec, err := testClient(ts.URL).GetOpenAPISpec(context.Background())

	require.NoError(t, err)
	assert.JSONEq(t, `{"openapi": "3.1.0"}`, string(spec))
}

func TestGetOpenAPISpecRejectsNonJSON(t *testing.T) {
	ts := withTestServer(t, route{"GET", "/openapi.json", 200, `<html>maintenance</html>`, ""})
	defer ts.Close()

	_, err := testClient(ts.URL).GetOpenAPISpec(context.Background())

	assert.ErrorContains(t, err, "maintenance")
}
