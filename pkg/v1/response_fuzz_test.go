package v1

import (
	"bytes"
	"testing"
)

// FuzzHandleResponse feeds arbitrary bodies to the decoding of responses from
// the legacy CCP API. The check is that decoding never panics; malformed input
// must come back as an error.
func FuzzHandleResponse(f *testing.F) {
	f.Add([]byte(`{"serverrequestid":"1","clientrequestid":"","action":"infodnsrecords","status":"success","statuscode":2000,"shortmessage":"ok","longmessage":"","responsedata":[{"id":"1","hostname":"www","type":"A","destination":"192.0.2.1"}]}`))
	f.Add([]byte(`{"action":"login","status":"error","statuscode":4013,"shortmessage":"Login failed","longmessage":"invalid password","responsedata":""}`))
	f.Add([]byte(`{"status":"success","responsedata":null}`))
	f.Add([]byte(`{"status":"success","responsedata":[1,2,3]}`))
	f.Add([]byte(`not json`))
	f.Add([]byte(``))

	f.Fuzz(func(t *testing.T, body []byte) {
		var records []DnsRecord
		_, _ = handleResponse("fuzz", bytes.NewBuffer(body), &records)
	})
}
