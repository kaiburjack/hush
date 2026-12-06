package server

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/store"
)

// recordingStore keeps every record and owner key written, as a
// database-read attacker would see them.
type recordingStore struct {
	store.Store
	mu     sync.Mutex
	writes []store.Record
}

func (r *recordingStore) Create(ctx context.Context, rec store.Record) error {
	r.mu.Lock()
	r.writes = append(r.writes, rec)
	r.mu.Unlock()
	return r.Store.Create(ctx, rec)
}

func (r *recordingStore) Update(ctx context.Context, k store.Kind, id string, fn store.UpdateFunc) (store.Record, error) {
	rec, err := r.Store.Update(ctx, k, id, fn)
	if err == nil {
		r.mu.Lock()
		r.writes = append(r.writes, rec)
		r.mu.Unlock()
	}
	return rec, err
}

// M2 (review2 PROBE 4): a database reader can't link restricted secrets or
// receipts to plaintext addresses: no stored record or owner key contains
// an email address, and the restricted secret's owner/recipient columns
// don't join to any plaintext creator field.
func TestPIILinkability(t *testing.T) {
	t.Parallel()

	rs0 := &recordingStore{Store: store.NewMemory()}
	e, _ := parityEnv(t, nil)
	// Rebuild the env around the recording store with the same config.
	cfg := e.srv.cfg
	e = newEnvWith(t, rs0, func(c *config.Config) { *c = cfg; c.Addr = "127.0.0.1:0" })
	alice := e.signedIn(t, "alice@example.com")
	bob := e.signedIn(t, "bob@example.com")
	mustCreate(t, alice, map[string]any{"notify": true, "notifyLabel": "label"})
	mustCreate(t, bob, nil)
	rs := mustCreate(t, alice, map[string]any{"recipient": "bob@example.com", "oneTime": false})
	if r := bob.do("POST", "/api/secrets/"+rs.ID+"/open", nil); r.status != 200 {
		t.Fatalf("bob open %d %s", r.status, r.body)
	}
	if r := alice.do("POST", "/api/requests", map[string]any{"publicKey": requestKey(), "replyVerifier": replyVerifier(), "expiresIn": 3600, "responseExpiresIn": 3600, "notify": true}); r.status != 201 {
		t.Fatalf("request: %d %s", r.status, r.body)
	}
	rs0.mu.Lock()
	defer rs0.mu.Unlock()
	if len(rs0.writes) < 5 {
		t.Fatalf("only %d writes recorded", len(rs0.writes))
	}
	for _, w := range rs0.writes {
		// Base64 and hex never contain '@' or '.', so these can't match by chance.
		for _, pii := range []string{"alice@", "bob@", "@example.com", "example.com"} {
			if strings.Contains(strings.ToLower(string(w.Data)), pii) || strings.Contains(strings.ToLower(w.Owner), pii) || strings.Contains(strings.ToLower(w.ID), pii) {
				t.Errorf("%s record %.8s… stores %q in plaintext: owner=%q data=%s", w.Kind, w.ID, pii, w.Owner, w.Data)
			}
		}
	}
	// The restricted secret's recipient binding is per-secret (keyed by the
	// secret ID), so it never equals any owner key.
	sr := loadSecret(t, e, rs.ID)
	for _, w := range rs0.writes {
		if sr.RecipientSub != "" && (w.Owner == sr.RecipientSub || strings.Contains(string(w.Data), `"`+sr.RecipientSub+`"`) && w.ID != rs.ID) {
			t.Errorf("recipient binding of %.8s… joins to %s %.8s…", rs.ID, w.Kind, w.ID)
		}
	}
}
