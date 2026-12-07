package server

import (
	"net/http"
	"time"
)

// testTransport carries every HTTP request these tests make. Not
// http.DefaultTransport: httptest.Server.Close, in any test running in
// parallel, closes that transport's idle connections, and a request that has
// just picked one of them up fails with "http: CloseIdleConnections called".
// internal/server's TestTestsUseOwnHTTPTransport keeps it that way.
var testTransport http.RoundTripper = &http.Transport{
	ForceAttemptHTTP2:     true,
	MaxIdleConns:          100,
	IdleConnTimeout:       90 * time.Second,
	TLSHandshakeTimeout:   10 * time.Second,
	ExpectContinueTimeout: time.Second,
}

// testClient replaces http.DefaultClient in tests.
var testClient = &http.Client{Transport: testTransport}
