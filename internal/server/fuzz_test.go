package server

import (
	"bytes"
	"net/http/httptest"
	"net/mail"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/HBTGmbH/hush/internal/blob"
	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/events"
	"github.com/HBTGmbH/hush/internal/hushcrypto"
	"github.com/HBTGmbH/hush/internal/store"
)

// validRecipient accepts only addresses the mailer (net/mail) can send to,
// and the normalised form keeps exactly one '@' (V9).
func FuzzValidRecipient(f *testing.F) {
	for _, s := range []string{"a@b.c", "A.B+x@Example.COM", "a..b@x", ".a@x", "a.@x", "a@x..y", "a@-x", "a@x.", "a'b@x", "a@b@c", "a@[1.2.3.4]", "\"a\"@x"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		out, ok := validRecipient(s)
		if !ok {
			return
		}
		if strings.Count(out, "@") != 1 {
			t.Fatalf("%q -> %q", s, out)
		}
		if a, err := mail.ParseAddress(out); err != nil || a.Address != out {
			t.Fatalf("validRecipient accepts %q but net/mail rejects or rewrites it: %v", s, err)
		}
	})
}

// The server's envelope check agrees with the client parser.
func FuzzEnvelopeAgreement(f *testing.F) {
	f.Add([]byte{1, 0}, false)
	f.Add(append([]byte{1, 1}, make([]byte, 44)...), true)
	f.Fuzz(func(t *testing.T, b []byte, pw bool) {
		srv := validEnvelope(b, pw)
		info, err := hushcrypto.ParseEnvelope(b)
		cli := err == nil && info.PasswordProtected == pw
		if srv != cli {
			t.Fatalf("server=%v client=%v for % x (pw=%v)", srv, cli, b, pw)
		}
	})
}

var (
	fuzzOnce sync.Once
	fuzzSrv  *Server
)

func fuzzServer(t testing.TB) *Server {
	fuzzOnce.Do(func() {
		cfg := config.Default()
		cfg.Database.Driver = "memory"
		cfg.Files.Dir = t.TempDir()
		cfg.RateLimit.Enabled = false
		cfg.Audit.Enabled = false
		bl, _ := blob.NewDisk(cfg.Files.Dir, testNamer(t))
		s, err := New(Options{Config: cfg, Store: store.NewMemory(), Blobs: bl, Bus: &events.Bus{},
			Static: fstest.MapFS{"index.html": {Data: []byte("<html><head><title>x</title></head></html>")}}, BaseURL: "http://127.0.0.1:1"})
		if err != nil {
			panic(err)
		}
		fuzzSrv = s
	})
	return fuzzSrv
}

// No JSON body on any JSON endpoint causes a 5xx or a panic (V4).
func FuzzJSONEndpoints(f *testing.F) {
	f.Add(uint8(0), []byte(`{"ciphertext":"AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","expiresIn":3600,"oneTime":true}`))
	f.Add(uint8(1), []byte(`{"publicKey":"","label":"","expiresIn":3600,"responseExpiresIn":3600}`))
	f.Add(uint8(2), []byte(`{"ciphertext":"","ephemeralPublicKey":"","hasFile":true,"fileSize":1e999,"keyVersion":1}`))
	f.Add(uint8(3), []byte(`{"email":"a@b.c","code":"123456"}`))
	f.Add(uint8(0), []byte(`{"a":{"b":[1,{"c":2,"C":3}]}}`))
	f.Fuzz(func(t *testing.T, which uint8, body []byte) {
		s := fuzzServer(t)
		paths := []string{"/api/secrets", "/api/requests", "/api/requests/AAAAAAAAAAAAAAAAAAAAAA/response", "/api/secrets/AAAAAAAAAAAAAAAAAAAAAA/code/verify", "/api/requests/AAAAAAAAAAAAAAAAAAAAAA/key"}
		p := paths[int(which)%len(paths)]
		m := "POST"
		if strings.HasSuffix(p, "/key") {
			m = "PUT"
		}
		r := httptest.NewRequestWithContext(t.Context(), m, p, bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Hush-Client", "1")
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code >= 500 {
			t.Fatalf("%s %s -> %d %s", m, p, w.Code, w.Body.String())
		}
	})
}
