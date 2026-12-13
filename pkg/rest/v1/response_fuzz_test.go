package v1

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// fuzzResponseServer answers every request with the given body, so a fuzzed
// input is what the REST client parses. It never leaves the local machine.
func fuzzResponseServer(t *testing.T, body []byte) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// FuzzRestResponse feeds arbitrary bodies to the response decoding of the REST
// client. The check is that decoding never panics; malformed input must come
// back as an error.
func FuzzRestResponse(f *testing.F) {
	f.Add([]byte(`{"success":true,"result":[{"id":1,"name":"example.com"}],"meta":{"totalCount":1}}`))
	f.Add([]byte(`{"success":true,"result":[]}`))
	f.Add([]byte(`{"success":false,"errors":[{"code":"4001","message":"not found"}]}`))
	f.Add([]byte(`{"success":true,"result":null}`))
	f.Add([]byte(`<html>502 Bad Gateway</html>`))
	f.Add([]byte(``))

	f.Fuzz(func(t *testing.T, body []byte) {
		srv := fuzzResponseServer(t, body)
		client := NewClient("test-key", &ClientOptions{Endpoint: srv.URL})
		_, _, _ = client.ListDomains(context.Background(), nil)
	})
}
