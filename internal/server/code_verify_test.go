package server

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/store"
)

// writeCountingStore counts updates that wrote a record.
type writeCountingStore struct {
	store.Store
	writes atomic.Int64
}

func (s *writeCountingStore) Update(ctx context.Context, kind store.Kind, id string, fn store.UpdateFunc) (store.Record, error) {
	return s.Store.Update(ctx, kind, id, func(cur store.Record) (*store.Record, error) {
		next, err := fn(cur)
		if err == nil && next != nil {
			s.writes.Add(1)
		}
		return next, err
	})
}

// L5: a code guess with a wrong address does the same store work as one
// with the recipient's address (no timing side channel), and never counts
// against the recipient's code.
func TestVerifyCodeWrongAddressEqualWork(t *testing.T) {
	t.Parallel()

	st := &writeCountingStore{Store: store.NewMemory()}
	e := newEnvWith(t, st, func(c *config.Config) {
		c.Auth.Enabled, c.Auth.Mock, c.Auth.SessionKey = true, true, parityKey
		c.PublicURL, c.Addr = "http://127.0.0.1:1", "127.0.0.1:0"
		c.Auth.AllowedDomains = []string{"example.com"}
		c.RestrictedRecipients.Enabled, c.RestrictedRecipients.EmailCodes = true, true
	})
	ctx := context.Background()
	id := newID()
	pii, err := e.srv.sealPII(string(store.KindSecret), id, secretPII{Recipient: "bob@partner.test", Sender: "alice@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	const code = "123456"
	rec := secretRec{Ciphertext: []byte("x"), OneTime: true, Restricted: true, PII: pii, CreatedAt: time.Now(),
		CodeMAC: e.srv.codeMAC(id, "bob@partner.test", code), CodeExp: time.Now().Add(10 * time.Minute)}
	if err := st.Create(ctx, store.Record{Kind: store.KindSecret, ID: id, Data: encodeRec(rec), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	fails := func() int {
		r, err := st.Get(ctx, store.KindSecret, id)
		if err != nil {
			t.Fatal(err)
		}
		sr, err := decodeRec[secretRec](r)
		if err != nil {
			t.Fatal(err)
		}
		return sr.CodeFails
	}
	guess := func(email, c string) (int, int64) {
		t.Helper()
		before := st.writes.Load()
		r := e.do("POST", "/api/secrets/"+id+"/code/verify", map[string]any{"email": email, "code": c})
		return r.status, st.writes.Load() - before
	}

	stWrong, wWrong := guess("eve@partner.test", code)
	stRight, wRight := guess("bob@partner.test", "654321")
	if stWrong != 403 || stRight != 403 {
		t.Fatalf("statuses: wrong address %d, wrong code %d", stWrong, stRight)
	}
	if wWrong != wRight || wWrong != 1 {
		t.Fatalf("store writes differ: wrong address %d, recipient %d", wWrong, wRight)
	}
	if n := fails(); n != 1 {
		t.Fatalf("fails after one counted guess: %d", n)
	}
	// Many wrong-address guesses (more than codeMaxFails) never burn the code.
	for range 2 * codeMaxFails {
		if s, _ := guess("eve@partner.test", "000000"); s != 403 {
			t.Fatalf("wrong address: %d", s)
		}
	}
	if n := fails(); n != 1 {
		t.Fatalf("wrong-address guesses counted: %d", n)
	}
	if s, _ := guess("Bob@Partner.test", code); s != 204 {
		t.Fatalf("right code after wrong-address guesses: %d", s)
	}
}
