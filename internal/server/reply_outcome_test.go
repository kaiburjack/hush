package server

import (
	"bytes"
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/events"
	"github.com/HBTGmbH/hush/internal/store"
)

// attachUnknownStore reports an unknown outcome for the first request
// Update (a reply's attach), after applying it or not; with failReads,
// request reads and updates (the fence) fail from then on, and with
// fenceUnknown the next request Update (the fence) is applied but reported
// with an unknown outcome.
type attachUnknownStore struct {
	store.Store
	apply, failReads, fenceUnknown bool
	fired, reading, fenced         atomic.Bool
}

func (a *attachUnknownStore) Update(ctx context.Context, k store.Kind, id string, fn store.UpdateFunc) (store.Record, error) {
	if k == store.KindRequest && a.fired.CompareAndSwap(false, true) {
		if a.apply {
			if _, err := a.Store.Update(ctx, k, id, fn); err != nil {
				return store.Record{}, err
			}
		}
		a.reading.Store(a.failReads)
		return store.Record{}, store.ErrOutcomeUnknown
	}
	if k == store.KindRequest && a.reading.Load() {
		return store.Record{}, errInjected
	}
	if k == store.KindRequest && a.fenceUnknown && a.fenced.CompareAndSwap(false, true) {
		if _, err := a.Store.Update(ctx, k, id, fn); err != nil {
			return store.Record{}, err
		}
		return store.Record{}, store.ErrOutcomeUnknown
	}
	return a.Store.Update(ctx, k, id, fn)
}

func (a *attachUnknownStore) Get(ctx context.Context, k store.Kind, id string) (store.Record, error) {
	if k == store.KindRequest && a.reading.Load() {
		return store.Record{}, errInjected
	}
	return a.Store.Get(ctx, k, id)
}

// A reply whose attach to its request has an unknown outcome is deleted
// only once the request shows it was not attached. Before, it was always
// deleted: a request fulfilled by an applied attach then had no reply.
func TestReplyAttachOutcomeUnknown(t *testing.T) {
	t.Parallel()

	newEnvFor := func(t *testing.T, st *attachUnknownStore) *env {
		st.Store = store.NewMemory()
		return newFaultEnv(t, st, faultOpts{fastRetries: true, mutate: func(c *config.Config) { c.Limits.MaxTotalBytes = 1 << 30 }})
	}
	replyExists := func(e *env, id string) bool {
		_, err := e.st.Get(context.Background(), store.KindSecret, id)
		return err == nil
	}

	t.Run("applied: success", func(t *testing.T) {
		t.Parallel()

		e := newEnvFor(t, &attachUnknownStore{apply: true})
		cr := createRequest(t, e)
		r := respond(e, cr.ID)
		if r.status != 201 {
			t.Fatalf("respond: %d %s", r.status, r.body)
		}
		var out struct{ SecretID string }
		r.json(&out)
		st := requestState(t, e, cr)
		if st.Status != reqFulfilled || st.SecretID == nil || *st.SecretID != out.SecretID || !replyExists(e, out.SecretID) {
			t.Fatalf("request %+v, reply kept %v", st, replyExists(e, out.SecretID))
		}
		if n := e.count(events.RequestFulfilled, nil); n != 1 {
			t.Fatalf("request.fulfilled events: %d", n)
		}
	})

	t.Run("applied, file reply: success", func(t *testing.T) {
		t.Parallel()

		e := newEnvFor(t, &attachUnknownStore{apply: true})
		cr := createRequest(t, e)
		fr := respondWithFile(t, e, cr.ID, 1000)
		if st := requestState(t, e, cr); st.Status != reqFulfilling || !replyExists(e, fr.SecretID) {
			t.Fatalf("request %+v", st)
		}
		if r := e.do("PUT", "/api/secrets/"+fr.SecretID+"/file", bytes.Repeat([]byte("x"), 1000), "X-Upload-Token", *fr.UploadToken); r.status != 204 {
			t.Fatalf("upload: %d %s", r.status, r.body)
		}
		if st := requestState(t, e, cr); st.Status != reqFulfilled {
			t.Fatalf("after the upload: %+v", st)
		}
	})

	t.Run("not applied: retryable, reply deleted", func(t *testing.T) {
		t.Parallel()

		e := newEnvFor(t, &attachUnknownStore{})
		cr := createRequest(t, e)
		r := respond(e, cr.ID)
		if r.status != 503 || errCode(r) != "unavailable" || r.header.Get("Retry-After") == "" {
			t.Fatalf("respond: %d %v %s", r.status, r.header, r.body)
		}
		if st := requestState(t, e, cr); st.Status != reqOpen {
			t.Fatalf("request %+v", st)
		}
		if q := quotaCounter(t, e.st); q != `{"n":0}` {
			t.Fatalf("reply bytes not released: %s", q)
		}
		if r := respond(e, cr.ID); r.status != 201 {
			t.Fatalf("retry: %d %s", r.status, r.body)
		}
	})

	// The fence's own outcome is unknown: the attach could still land, so
	// the reply stays.
	t.Run("fence unknown: outcome_unknown, reply kept", func(t *testing.T) {
		t.Parallel()

		st := &attachUnknownStore{fenceUnknown: true}
		e := newEnvFor(t, st)
		cr := createRequest(t, e)
		r := respond(e, cr.ID)
		if r.status != 503 || errCode(r) != "outcome_unknown" || r.header.Get("Retry-After") == "" {
			t.Fatalf("respond: %d %v %s", r.status, r.header, r.body)
		}
		if n := secretCount(t, st.Store); n != 1 {
			t.Fatalf("the reply was deleted: %d secrets", n)
		}
	})

	t.Run("unreadable: outcome_unknown, reply kept", func(t *testing.T) {
		t.Parallel()

		st := &attachUnknownStore{apply: true, failReads: true}
		e := newEnvFor(t, st)
		cr := createRequest(t, e)
		r := respond(e, cr.ID)
		if r.status != 503 || errCode(r) != "outcome_unknown" || r.header.Get("Retry-After") == "" {
			t.Fatalf("respond: %d %v %s", r.status, r.header, r.body)
		}
		st.reading.Store(false)
		s := requestState(t, e, cr)
		if s.Status != reqFulfilled || s.SecretID == nil || !replyExists(e, *s.SecretID) {
			t.Fatalf("the attached reply was deleted: %+v", s)
		}
	})
}

// The 503 for an attach that was not applied is the store-outage answer.
func TestAttachOutcomeMapping(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	cr := createRequest(t, e)
	ctx := context.Background()
	if err := e.srv.attachOutcome(ctx, cr.ID, "x"); !errors.Is(err, errNotAttached) {
		t.Fatalf("open, not attached: %v", err)
	}
	// Gone: nothing to fence (a delayed attach could revive an expired
	// Redis record), so the outcome stays unknown.
	if err := e.srv.attachOutcome(ctx, "missing", "x"); !errors.Is(err, store.ErrOutcomeUnknown) {
		t.Fatalf("missing: %v", err)
	}
	if r := respond(e, cr.ID); r.status != 201 {
		t.Fatalf("respond: %d", r.status)
	}
	if err := e.srv.attachOutcome(ctx, cr.ID, "x"); !errors.Is(err, errConflict) {
		t.Fatalf("answered by another reply: %v", err)
	}
}

// secretCount counts the stored secret records.
func secretCount(t *testing.T, st store.Store) int {
	t.Helper()
	ss, ok := st.(store.SnapshotScanner)
	if !ok {
		t.Fatalf("%T cannot scan", st)
	}
	n := 0
	if _, _, err := ss.ScanSnapshot(context.Background(), store.KindQuota, totalBytesID, store.KindSecret,
		func(store.Record) error { n++; return nil }); err != nil {
		t.Fatal(err)
	}
	return n
}
