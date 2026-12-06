package server

import (
	"testing"
	"time"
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
