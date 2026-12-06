package server

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HBTGmbH/hush/internal/events"
	"github.com/HBTGmbH/hush/internal/store"
)

// L6: notification mails to one address are capped per window; the rest
// are dropped (never queued), other addresses are unaffected.
func TestNotificationBudgetPerAddress(t *testing.T) {
	t.Parallel()

	e, sink := parityEnv(t, nil)
	alice := e.signedIn(t, "alice@example.com")
	bob := e.signedIn(t, "bob@example.com")
	// Use up all but one of alice's budget directly.
	for range notifyCapPerAddress - 1 {
		if !e.srv.notifyBudget(t.Context(), "Alice@Example.com", "secret.viewed") {
			t.Fatal("budget exhausted early")
		}
	}
	for i := range 3 {
		c := mustCreate(t, alice, map[string]any{"notify": true})
		if r := bob.do("POST", "/api/secrets/"+c.ID+"/open", nil); r.status != 200 {
			t.Fatalf("open %d: %d", i, r.status)
		}
	}
	// One to bob (fresh budget) as a barrier.
	c := mustCreate(t, bob, map[string]any{"notify": true})
	if r := alice.do("POST", "/api/secrets/"+c.ID+"/open", nil); r.status != 200 {
		t.Fatal(r.status)
	}
	msgs := sink.Wait(2, 5*time.Second)
	time.Sleep(100 * time.Millisecond)
	if n := len(sink.Messages()); n != 2 || len(msgs) < 2 {
		t.Fatalf("%d mails, want 2 (one to alice within budget, one to bob)", n)
	}
	to := map[string]int{}
	for _, m := range sink.Messages() {
		to[m.To[0]]++
	}
	if to["alice@example.com"] != 1 || to["bob@example.com"] != 1 {
		t.Fatalf("recipients %v", to)
	}
}

// racingStore runs the first update of kind's function once on the current
// record and drops the result (a run that lost a WATCH race), lets race run
// meanwhile, and then applies the update: the function runs again, on the
// record race left.
type racingStore struct {
	store.Store
	kind  store.Kind
	race  func()
	fired atomic.Bool
}

func (s *racingStore) Update(ctx context.Context, k store.Kind, id string, fn store.UpdateFunc) (store.Record, error) {
	if k == s.kind && s.fired.CompareAndSwap(false, true) {
		if cur, err := s.Store.Get(ctx, k, id); err == nil {
			_, _ = fn(cur) // the lost run
		}
		s.race()
	}
	return s.Store.Update(ctx, k, id, fn)
}

// Two first views at once: the receipt update of the one that loses the race
// is re-run, and must not send a second "viewed" mail with the address its
// lost run had taken.
func TestFirstViewMailOnceWhenReceiptUpdateReruns(t *testing.T) {
	t.Parallel()

	e, sink := parityEnv(t, nil)
	alice := e.signedIn(t, "alice@example.com")
	bob := e.signedIn(t, "bob@example.com")
	c := mustCreate(t, alice, map[string]any{"notify": true, "oneTime": false})
	open := func(id string) {
		if r := bob.do("POST", "/api/secrets/"+id+"/open", nil); r.status != 200 {
			t.Errorf("open: %d %s", r.status, r.body)
		}
	}
	e.srv.store = &racingStore{Store: e.srv.store, kind: store.KindReceipt, race: func() { open(c.ID) }}
	open(c.ID)
	// Barrier: the mail queue is FIFO, so once this mail arrived every
	// earlier one has.
	b := mustCreate(t, alice, map[string]any{"notify": true})
	open(b.ID)
	sink.Wait(2, 5*time.Second)
	n := 0
	for _, m := range sink.Messages() {
		if strings.Contains(m.Text, opaqueID(c.ID)) {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d 'viewed' mails for one secret, want 1", n)
	}
}

// A code request whose secret update is re-run after it lost to the request
// that took the last code: only the winner locks the codes (one
// secret.code_locked), the loser's lost run must not.
func TestCodeLockedOnceWhenSecretUpdateReruns(t *testing.T) {
	t.Parallel()

	e, _ := parityEnv(t, nil)
	alice := e.signedIn(t, "alice@example.com")
	c := mustCreate(t, alice, map[string]any{"recipient": "x@partner.test", "oneTime": false})
	mutateSecret(t, e, c.ID, func(sr *secretRec) { sr.CodeTotal = codeMaxTotal - 1 })
	e.srv.store = &racingStore{Store: e.srv.store, kind: store.KindSecret, race: func() {
		mutateSecret(t, e, c.ID, func(sr *secretRec) { sr.CodeTotal = codeMaxTotal }) // the winner took the last code
	}}
	e.srv.processCodeRequest(t.Context(), c.ID, "x@partner.test", events.Event{Type: events.SecretCodeRequested, SecretID: c.ID})
	if n := e.count(events.SecretCodeLocked, nil); n != 0 {
		t.Fatalf("%d secret.code_locked events from the request that lost, want 0", n)
	}
	if n := e.count(events.SecretCodeRequested, func(ev events.Event) bool { return ev.Details["sent"] == false }); n != 1 {
		t.Fatalf("code requests not sent: %d", n)
	}
}
