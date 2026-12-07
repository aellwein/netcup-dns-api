package v1

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
)

// RecordType is the type of a DNS record.
type RecordType string

// Record types accepted by the API. GetRecordTypes returns the list the server
// currently supports.
const (
	RecordTypeA          RecordType = "A"
	RecordTypeAAAA       RecordType = "AAAA"
	RecordTypeCAA        RecordType = "CAA"
	RecordTypeCNAME      RecordType = "CNAME"
	RecordTypeDS         RecordType = "DS"
	RecordTypeMX         RecordType = "MX"
	RecordTypeNS         RecordType = "NS"
	RecordTypeOPENPGPKEY RecordType = "OPENPGPKEY"
	RecordTypeSRV        RecordType = "SRV"
	RecordTypeSMIMEA     RecordType = "SMIMEA"
	RecordTypeSSHFP      RecordType = "SSHFP"
	RecordTypeTLSA       RecordType = "TLSA"
	RecordTypeTXT        RecordType = "TXT"
)

// SortDirection is the order of a sorted listing.
type SortDirection string

const (
	SortAscending  SortDirection = "asc"
	SortDescending SortDirection = "desc"
)

// Sort fields of the domain listing.
const (
	DomainSortById   = "domainId"
	DomainSortByFqdn = "fqdn"
)

// Meta describes how a listing was sorted and paginated.
type Meta struct {
	Sort       *Sort       `json:"sort"`
	Pagination *Pagination `json:"pagination"`
}

// Sort is the sort order applied to a listing.
type Sort struct {
	Field     string        `json:"field"`
	Direction SortDirection `json:"direction"`
}

// Pagination locates a page within a listing. A field the API leaves out, such
// as NextPage on the last page, is zero.
type Pagination struct {
	Page         int `json:"page"`
	PerPage      int `json:"perPage"`
	TotalEntries int `json:"totalEntries"`
	PreviousPage int `json:"previousPage"`
	NextPage     int `json:"nextPage"`
	LastPage     int `json:"lastPage"`
}

// ListOptions sorts and paginates a listing. Zero values are not sent, which
// leaves the choice to the API.
type ListOptions struct {
	// Field is the field to sort by.
	Field     string
	Direction SortDirection
	// Page is the page number, starting at 1.
	Page    int
	PerPage int
}

func (o ListOptions) values() url.Values {
	v := url.Values{}
	if o.Field != "" {
		v.Set("field", o.Field)
	}
	if o.Direction != "" {
		v.Set("direction", string(o.Direction))
	}
	if o.Page > 0 {
		v.Set("page", strconv.Itoa(o.Page))
	}
	if o.PerPage > 0 {
		v.Set("perPage", strconv.Itoa(o.PerPage))
	}
	return v
}

// DomainListOptions filters, sorts and paginates the domain listing.
type DomainListOptions struct {
	ListOptions
	Fqdn     string
	DomainId int
}

// Revision is a version of the DNS zone of a domain. Records are read and
// changed within a revision, and CommitRevision publishes the changes.
type Revision struct {
	Identifier string `json:"identifier"`
	CreatedAt  string `json:"createdAt"`
	ModifiedAt string `json:"modifiedAt"`
	State      string `json:"state"`
	// Serial is the zone serial, nil if the revision has none.
	Serial *int64 `json:"serial"`
}

// Record is a DNS record within a revision.
type Record struct {
	Identifier string `json:"identifier"`
	// Name is relative to the zone, or "@" for the zone apex.
	Name  string     `json:"name"`
	Type  RecordType `json:"type"`
	Rdata string     `json:"rdata"`
	// Ttl is nil if the record has none of its own.
	Ttl *int `json:"ttl"`
	// Immutable marks a record that cannot be changed.
	Immutable bool `json:"immutable"`
}

// RecordInput describes a record to be created or deleted. All fields are
// required.
type RecordInput struct {
	// Name is relative to the zone, such as "www" or "sub1.sub2". Use "@" for
	// the zone apex and "*" as wildcard label.
	Name string     `json:"name"`
	Type RecordType `json:"type"`
	// Rdata is the record data in zone file format, for example
	// "10 mail.example.com." for an MX record.
	Rdata string `json:"rdata"`
	Ttl   int    `json:"ttl"`
}

// ChangeSet is a batch of record deletions and creations applied in one call.
type ChangeSet struct {
	// AutoCommit publishes the changes without a separate CommitRevision.
	AutoCommit bool `json:"autoCommit"`
	// Strict is passed on to the API, whose specification does not define it
	// further.
	Strict bool          `json:"strict"`
	Create []RecordInput `json:"create,omitempty"`
	Delete []RecordInput `json:"delete,omitempty"`
}

// ListDomains returns the domains of the account. The options may be nil.
//
// The API reports an empty result, including a page past the last one, as an
// *APIError with code "resourceDoesNotExist".
func (c *Client) ListDomains(ctx context.Context, options *DomainListOptions) ([]Domain, *Meta, error) {
	query := url.Values{}
	if options != nil {
		query = options.values()
		if options.Fqdn != "" {
			query.Set("fqdn", options.Fqdn)
		}
		if options.DomainId > 0 {
			query.Set("domainId", strconv.Itoa(options.DomainId))
		}
	}
	var domains []Domain
	meta, err := c.doWithMeta(ctx, http.MethodGet, withQuery("domain", query), nil, &domains)
	return domains, meta, err
}

// GetRecordTypes returns the record types the API supports.
func (c *Client) GetRecordTypes(ctx context.Context) ([]RecordType, error) {
	var result struct {
		Type []RecordType `json:"type"`
	}
	err := c.do(ctx, http.MethodGet, "dns/recordType", nil, &result)
	return result.Type, err
}

// ListRevisions returns the zone revisions of a domain. The options may be nil.
func (c *Client) ListRevisions(ctx context.Context, domainId int, options *ListOptions) ([]Revision, *Meta, error) {
	query := url.Values{}
	if options != nil {
		query = options.values()
	}
	var revisions []Revision
	meta, err := c.doWithMeta(ctx, http.MethodGet, withQuery(revisionsPath(domainId), query), nil, &revisions)
	return revisions, meta, err
}

// CreateRevision creates a new zone revision to make changes in.
func (c *Client) CreateRevision(ctx context.Context, domainId int) (*Revision, error) {
	return c.revision(ctx, http.MethodPost, revisionsPath(domainId), nil)
}

// GetRevision returns a single zone revision.
func (c *Client) GetRevision(ctx context.Context, domainId int, revisionId string) (*Revision, error) {
	return c.revision(ctx, http.MethodGet, revisionPath(domainId, revisionId), nil)
}

// DeleteRevision discards a zone revision.
func (c *Client) DeleteRevision(ctx context.Context, domainId int, revisionId string) error {
	return c.do(ctx, http.MethodDelete, revisionPath(domainId, revisionId), nil, nil)
}

// CommitRevision publishes a zone revision.
func (c *Client) CommitRevision(ctx context.Context, domainId int, revisionId string) (*Revision, error) {
	return c.revision(ctx, http.MethodPost, revisionPath(domainId, revisionId)+"/commit", nil)
}

// ListRecords returns the records of a revision. The endpoint takes no paging
// parameters, but reports pagination in the returned *Meta.
func (c *Client) ListRecords(ctx context.Context, domainId int, revisionId string) ([]Record, *Meta, error) {
	var records []Record
	meta, err := c.doWithMeta(ctx, http.MethodGet, recordsPath(domainId, revisionId), nil, &records)
	return records, meta, err
}

// GetRecord returns a single record of a revision.
func (c *Client) GetRecord(ctx context.Context, domainId int, revisionId string, recordId string) (*Record, error) {
	return c.record(ctx, http.MethodGet, recordPath(domainId, revisionId, recordId), nil)
}

// CreateRecord adds a record to a revision. It takes effect once the revision
// is committed.
func (c *Client) CreateRecord(ctx context.Context, domainId int, revisionId string, input RecordInput) (*Record, error) {
	return c.record(ctx, http.MethodPost, recordsPath(domainId, revisionId), input)
}

// DeleteRecord removes a record from a revision. It takes effect once the
// revision is committed.
func (c *Client) DeleteRecord(ctx context.Context, domainId int, revisionId string, recordId string) error {
	return c.do(ctx, http.MethodDelete, recordPath(domainId, revisionId, recordId), nil, nil)
}

// ApplyChangeSet applies a change set to the zone of a domain and returns the
// resulting revision.
func (c *Client) ApplyChangeSet(ctx context.Context, domainId int, changes ChangeSet) (*Revision, error) {
	return c.revision(ctx, http.MethodPost, fmt.Sprintf("domain/%d/changeset", domainId), changes)
}

// ApplyRevisionChangeSet applies a change set to an existing revision.
func (c *Client) ApplyRevisionChangeSet(ctx context.Context, domainId int, revisionId string, changes ChangeSet) (*Revision, error) {
	return c.revision(ctx, http.MethodPost, revisionPath(domainId, revisionId)+"/changeset", changes)
}

// GetOpenAPISpec returns the OpenAPI description of the API as served. Unlike
// all other responses it is not wrapped in the response envelope.
func (c *Client) GetOpenAPISpec(ctx context.Context) (json.RawMessage, error) {
	const path = "openapi.json"
	status, raw, err := c.send(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	if status >= 400 {
		apiErr := &APIError{StatusCode: status, Method: http.MethodGet, Path: path}
		var envelope response
		if json.Unmarshal(raw, &envelope) == nil {
			apiErr.Errors = envelope.Errors
		}
		return nil, apiErr
	}
	if !json.Valid(raw) {
		return nil, fmt.Errorf("%s %s did not return JSON (HTTP %d): %s", http.MethodGet, path, status, excerpt(raw))
	}
	return raw, nil
}

func (c *Client) revision(ctx context.Context, method string, path string, body interface{}) (*Revision, error) {
	var revision Revision
	if err := c.do(ctx, method, path, body, &revision); err != nil {
		return nil, err
	}
	return &revision, nil
}

func (c *Client) record(ctx context.Context, method string, path string, body interface{}) (*Record, error) {
	var record Record
	if err := c.do(ctx, method, path, body, &record); err != nil {
		return nil, err
	}
	return &record, nil
}

func withQuery(path string, query url.Values) string {
	if len(query) == 0 {
		return path
	}
	return path + "?" + query.Encode()
}

func revisionsPath(domainId int) string {
	return fmt.Sprintf("domain/%d/dns/revision", domainId)
}

func revisionPath(domainId int, revisionId string) string {
	return revisionsPath(domainId) + "/" + url.PathEscape(revisionId)
}

func recordsPath(domainId int, revisionId string) string {
	return revisionPath(domainId, revisionId) + "/record"
}

func recordPath(domainId int, revisionId string, recordId string) string {
	return recordsPath(domainId, revisionId) + "/" + url.PathEscape(recordId)
}
