package server

// Regression tests for the server review: stuck uploads (M1), stuck
// "fulfilling" requests (M2), upload deadlines and the IPv6 /48 byte quota
// (M3), refunds of failed creates (L1), the total-bytes re-derivation under
// concurrency (L3) and deleting a file secret with its upload token (W3).

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"

	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/events"
	"github.com/HBTGmbH/hush/internal/store"
)

// storeBackends returns a constructor per store backend. Redis runs on
// miniredis, and also on a real Redis/Valkey when HUSH_TEST_REDIS_URL is
// set (each test uses its own key prefix).
func storeBackends() map[string]func(t *testing.T) store.Store {
	b := map[string]func(t *testing.T) store.Store{
		"memory": func(*testing.T) store.Store { return store.NewMemory() },
		"sqlite": func(t *testing.T) store.Store {
			st, err := store.OpenSQLite(filepath.Join(t.TempDir(), "t.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = st.Close() })
			return st
		},
		"redis": func(t *testing.T) store.Store {
			mr := miniredis.RunT(t)
			st, err := store.OpenRedis("redis://"+mr.Addr(), "t:")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = st.Close() })
			return st
		},
	}
	if u := os.Getenv("HUSH_TEST_REDIS_URL"); u != "" {
		b["valkey"] = func(t *testing.T) store.Store {
			st, err := store.OpenRedis(u, fmt.Sprintf("hush-test-%d:", time.Now().UnixNano()))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = st.Close() })
			return st
		}
	}
	return b
}

// M1: a file left "uploading" (the instance running the attempt crashed, or
// its revert failed) is taken over by the upload-token holder once the
// attempt is older than transfer_idle_timeout; the old attempt is fenced.
func TestStaleUploadTakeover(t *testing.T) {
	t.Parallel()

	for name, mk := range storeBackends() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			e := newEnvWith(t, mk(t), nil)
			payload := []byte("0123456789abcdef")
			// A record from before attempt tracking (no start time): stale.
			legacy := createFile(t, e, false, len(payload))
			mutateSecret(t, e, legacy.ID, func(sr *secretRec) { sr.FileState = fileUploading })
			if r := e.do("PUT", "/api/secrets/"+legacy.ID+"/file", payload, "X-Upload-Token", *legacy.UploadToken); r.status != 204 {
				t.Fatalf("takeover of an untracked attempt: %d %s", r.status, r.body)
			}

			c := createFile(t, e, false, len(payload))
			mutateSecret(t, e, c.ID, func(sr *secretRec) {
				sr.FileState, sr.UploadAttempt, sr.UploadProgress = fileUploading, "dead", time.Now()
			})
			if r := e.do("PUT", "/api/secrets/"+c.ID+"/file", payload, "X-Upload-Token", *c.UploadToken); r.status != 409 || errCode(r) != "upload_in_progress" {
				t.Fatalf("recent attempt elsewhere: %d %s", r.status, r.body)
			}
			// A wrong token never takes over.
			mutateSecret(t, e, c.ID, func(sr *secretRec) { sr.UploadProgress = time.Now().Add(-2 * e.srv.staleUploadAfter()) })
			if r := e.do("PUT", "/api/secrets/"+c.ID+"/file", payload, "X-Upload-Token", "nope"); r.status != 404 {
				t.Fatalf("wrong token: %d %s", r.status, r.body)
			}
			if r := e.do("PUT", "/api/secrets/"+c.ID+"/file", payload, "X-Upload-Token", *c.UploadToken); r.status != 204 {
				t.Fatalf("takeover of a stale attempt: %d %s", r.status, r.body)
			}
			if st := fileState(t, e, c.ID); st != fileReady {
				t.Fatalf("state %q", st)
			}
			// The old attempt, should it still run, can neither finish nor
			// revert the file.
			if _, err := e.srv.finishUpload(context.Background(), c.ID, "dead"); !errors.Is(err, errNotReady) {
				t.Fatalf("fenced finish: %v", err)
			}
			if e.srv.revertUpload(context.Background(), c.ID, "dead") {
				t.Fatal("fenced revert applied")
			}
			if got := e.download(c.ID); string(got) != string(payload) {
				t.Fatalf("download %q", got)
			}
		})
	}
}

// M1: concurrent takeovers of a stale attempt through two instances sharing
// the store: exactly one upload wins.
func TestStaleUploadTakeoverRace(t *testing.T) {
	t.Parallel()

	for name, mk := range storeBackends() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			st := mk(t)
			a, b := newEnvWith(t, st, nil), newEnvWith(t, st, nil)
			payload := make([]byte, 64<<10)
			c := createFile(t, a, false, len(payload))
			mutateSecret(t, a, c.ID, func(sr *secretRec) { sr.FileState, sr.UploadAttempt = fileUploading, "dead" })
			var wg sync.WaitGroup
			var ok atomic.Int32
			for i := range 8 {
				e := a
				if i%2 == 1 {
					e = b
				}
				wg.Go(func() {
					r := e.do("PUT", "/api/secrets/"+c.ID+"/file", payload, "X-Upload-Token", *c.UploadToken)
					switch {
					case r.status == 204:
						ok.Add(1)
					case r.status != 409:
						t.Errorf("upload: %d %s", r.status, r.body)
					}
				})
			}
			wg.Wait()
			if ok.Load() != 1 {
				t.Fatalf("%d uploads succeeded, want 1", ok.Load())
			}
			if s := fileState(t, a, c.ID); s != fileReady {
				t.Fatalf("state %q", s)
			}
		})
	}
}

// M2: a request "fulfilling" with a reply that no longer exists (swept, but
// the sweeper's report was lost) reopens when it is looked at.
func TestFulfillingWithoutReplyReopens(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	cr := createRequest(t, e)
	fr := respondWithFile(t, e, cr.ID, 1000)
	if _, err := e.st.Delete(context.Background(), store.KindSecret, fr.SecretID); err != nil {
		t.Fatal(err)
	}
	e.srv.SweepOnce(context.Background()) // reports nothing: the record is gone
	if st := requestState(t, e, cr); st.Status != reqOpen || st.SecretID != nil {
		t.Fatalf("after the lost sweep report: %+v", st)
	}
	if !e.audit.has(events.RequestReopened) {
		t.Fatal("no request.reopened event")
	}
	if r := respond(e, cr.ID); r.status != 201 {
		t.Fatalf("new reply: %d %s", r.status, r.body)
	}
}

// M3: every file secret (not only replies) must receive its file within
// limits.upload_window; after it the secret goes and its bytes are
// released.
func TestUploadWindowForAllFiles(t *testing.T) {
	// Not parallel: pins the global store.Now clock.
	e := newEnv(t, func(c *config.Config) {
		c.Limits.UploadWindow = config.Duration(time.Hour)
		c.Limits.MaxTotalBytes = 1 << 30
	})
	r := e.do("POST", "/api/secrets", map[string]any{"ciphertext": envelope(false, 64), "expiresIn": 7 * 86400,
		"hasFile": true, "fileSize": 1000, "receipt": true})
	if r.status != 201 {
		t.Fatalf("create: %d %s", r.status, r.body)
	}
	var c createSecretResp
	r.json(&c)
	rec, err := e.st.Get(context.Background(), store.KindSecret, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Until(rec.ExpiresAt); d > time.Hour || d < 50*time.Minute {
		t.Fatalf("pending file secret expires in %v, want the upload window", d)
	}
	// The status shows the secret's real expiry.
	var st secretStatusResp
	e.do("GET", "/api/secrets/"+c.ID, nil).json(&st)
	if !st.ExpiresAt.Equal(c.ExpiresAt) {
		t.Fatalf("status expiry %v, want %v", st.ExpiresAt, c.ExpiresAt)
	}
	if q := quotaCounter(t, e.st); q != `{"n":1064}` {
		t.Fatalf("reserved: %s", q)
	}
	setNow(t, time.Now().Add(61*time.Minute))
	e.srv.SweepOnce(context.Background())
	if q := quotaCounter(t, e.st); q != `{"n":0}` {
		t.Fatalf("released: %s", q)
	}
	var rr receiptResp
	e.do("GET", "/api/receipts", nil, "X-Receipt-Token", *c.ReceiptToken).json(&rr)
	if rr.Status != statusExpired {
		t.Fatalf("receipt %+v", rr)
	}

	// Uploaded in time: the full lifetime is restored.
	store.Now = time.Now
	payload := make([]byte, 100)
	d := createFile(t, e, false, len(payload))
	if r := e.do("PUT", "/api/secrets/"+d.ID+"/file", payload, "X-Upload-Token", *d.UploadToken); r.status != 204 {
		t.Fatalf("upload: %d %s", r.status, r.body)
	}
	if rec, err := e.st.Get(context.Background(), store.KindSecret, d.ID); err != nil || !rec.ExpiresAt.Equal(d.ExpiresAt) {
		t.Fatalf("after upload: expiry %v (%v), want %v", rec.ExpiresAt, err, d.ExpiresAt)
	}
}

// M3: clients rotating through the /64s of one IPv6 /48 share
// limits.bytes_per_ipv6_48_per_hour.
func TestIPv6PrefixByteQuota(t *testing.T) {
	t.Parallel()

	e := newEnv(t, func(c *config.Config) {
		c.TrustedProxies = []string{"127.0.0.1", "::1"}
		c.Limits.BytesPerIPPerHour, c.Limits.BytesPerIPv6PrefixPerHour = 1000, 2500
	})
	for i, ip := range []string{"2001:db8:1:1::1", "2001:db8:1:2::1"} {
		if r := textSecret(e, 1000, "X-Forwarded-For", ip); r.status != 201 {
			t.Fatalf("create %d: %d %s", i, r.status, r.body)
		}
	}
	r := textSecret(e, 1000, "X-Forwarded-For", "2001:db8:1:3::1")
	if r.status != 429 || errCode(r) != "quota_exceeded" {
		t.Fatalf("third /64 of the /48: %d %s", r.status, r.body)
	}
	if r := textSecret(e, 1000, "X-Forwarded-For", "2001:db8:2:1::1"); r.status != 201 {
		t.Fatalf("another /48: %d %s", r.status, r.body)
	}
	for _, ip := range []string{"198.51.100.1", "198.51.100.2", "198.51.100.3"} { // IPv4: per address only
		if r := textSecret(e, 1000, "X-Forwarded-For", ip); r.status != 201 {
			t.Fatalf("IPv4 %s: %d %s", ip, r.status, r.body)
		}
	}
}

type failSecretCreates struct {
	store.Store
	fail atomic.Bool
}

func (f *failSecretCreates) Create(ctx context.Context, r store.Record) error {
	if r.Kind == store.KindSecret && f.fail.Load() {
		return errFlaky
	}
	return f.Store.Create(ctx, r)
}

// L1: a create that fails after reserving its bytes refunds the hourly
// quotas too, not only the total.
func TestFailedCreatesRefundHourlyQuota(t *testing.T) {
	t.Parallel()

	st := &failSecretCreates{Store: store.NewMemory()}
	e := newEnvWith(t, st, func(c *config.Config) { c.Limits.BytesPerIPPerHour = 5000; c.Limits.MaxTotalBytes = 1 << 30 })
	st.fail.Store(true)
	for i := range 5 {
		if r := textSecret(e, 1000); r.status != 503 {
			t.Fatalf("failing create %d: %d %s", i, r.status, r.body)
		}
	}
	st.fail.Store(false)
	for i := range 5 {
		if r := textSecret(e, 1000); r.status != 201 {
			t.Fatalf("create %d after the outage: %d %s", i, r.status, r.body)
		}
	}
	if r := textSecret(e, 1000); r.status != 429 {
		t.Fatalf("over the quota: %d %s", r.status, r.body)
	}
}

// L1: replies that lose the race for a request refund their reservation.
func TestLostReplyRaceRefundsHourlyQuota(t *testing.T) {
	t.Parallel()

	e := newEnv(t, func(c *config.Config) { c.Limits.BytesPerIPPerHour = 8000 })
	e.client.Transport = &http.Transport{MaxIdleConnsPerHost: 20}
	cr := createRequest(t, e)
	var wg sync.WaitGroup
	var won atomic.Int32
	for range 6 {
		wg.Go(func() {
			if r := respond(e, cr.ID, "ciphertext", envelope(false, 1000)); r.status == 201 {
				won.Add(1)
			}
		})
	}
	wg.Wait()
	if won.Load() != 1 {
		t.Fatalf("%d replies won", won.Load())
	}
	for i := range 7 { // 1000 charged for the reply, 7000 left
		if r := textSecret(e, 1000); r.status != 201 {
			t.Fatalf("create %d: %d %s", i, r.status, r.body)
		}
	}
	if r := textSecret(e, 1000); r.status != 429 {
		t.Fatalf("over the quota: %d %s", r.status, r.body)
	}
}

// scanHooked runs hooks around a store's snapshot scan (before it, at the
// i-th record it visits, counted from 1, and after it), to model secrets
// created and deleted while the scan runs.
type scanHooked struct {
	store.Store
	before, after func()
	visit         func(i int, r store.Record)
}

func (s *scanHooked) ScanSnapshot(ctx context.Context, refKind store.Kind, refID string, kind store.Kind, fn func(store.Record) error) (store.Record, bool, error) {
	if s.before != nil {
		s.before()
	}
	ss, ok := s.Store.(store.SnapshotScanner)
	if !ok {
		return store.Record{}, false, errors.New("not a SnapshotScanner")
	}
	i := 0
	ref, found, err := ss.ScanSnapshot(ctx, refKind, refID, kind, func(r store.Record) error {
		if i++; s.visit != nil {
			s.visit(i, r)
		}
		return fn(r)
	})
	if s.after != nil {
		s.after()
	}
	return ref, found, err
}

// L3: the re-derivation counts any number of pending uploads (it stopped
// at store.ListLimit) and keeps changes made while it scans (it overwrote
// them).
func TestRederiveTotalBytesPagesAndConcurrency(t *testing.T) {
	t.Parallel()

	t.Run("many pending uploads", func(t *testing.T) {
		t.Parallel()

		e := newEnv(t, func(c *config.Config) { c.Limits.MaxTotalBytes = 1 << 40 })
		n := store.ListLimit + 200
		for i := range n {
			sr := secretRec{Ciphertext: make([]byte, 5), HasFile: true, FileSize: 10, FileState: filePending,
				UploadHash: hashToken("t"), CreatedAt: time.Now().Add(-time.Minute)}
			if err := e.st.Create(context.Background(), store.Record{Kind: store.KindSecret, ID: fmt.Sprintf("pending%015d", i), Data: encodeRec(sr),
				ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
				t.Fatal(err)
			}
		}
		e.srv.RederiveTotalBytes(context.Background())
		if q := quotaCounter(t, e.st); q != fmt.Sprintf(`{"n":%d}`, n*15) {
			t.Fatalf("re-derived %s, want %d", q, n*15)
		}
	})
	for name, mk := range storeBackends() {
		t.Run("concurrent changes/"+name, func(t *testing.T) {
			t.Parallel()

			st := &scanHooked{Store: mk(t)}
			e := newEnvWith(t, st, func(c *config.Config) { c.Limits.MaxTotalBytes = 1 << 40 })
			burn := createText(e, true) // 64 bytes, burned after the scan saw it
			createText(e, false)        // 64 bytes, kept
			st.visit = func(i int, _ store.Record) {
				if i == 1 { // created during the scan
					if r := textSecret(e, 500); r.status != 201 {
						t.Errorf("create: %d", r.status)
					}
				}
			}
			st.after = func() { burnSecret(t, e, burn.ID) }
			e.srv.RederiveTotalBytes(context.Background())
			if q := quotaCounter(t, e.st); q != `{"n":564}` { // keep (64) + the one created meanwhile (500)
				t.Fatalf("re-derived %s, want 564", q)
			}
		})
	}
}

// Two re-derivations whose scans both read the counter before either
// applied its correction (on Redis: the first one's lease ended with its
// scan, so another instance could scan before the correction landed)
// compute the same correction; it is applied once. It used to be applied
// twice, the counter then being off by the drift the other way.
func TestRederiveTotalBytesAppliesACorrectionOnce(t *testing.T) {
	t.Parallel()

	for name, mk := range storeBackends() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			st := &scanHooked{Store: mk(t)}
			e := newEnvWith(t, st, func(c *config.Config) { c.Limits.MaxTotalBytes = 1 << 40 })
			createText(e, false)            // 64 bytes, counted
			drift := fillerSecrets(t, e, 3) // 15 bytes the counter misses
			var once atomic.Bool
			st.after = func() {
				if once.CompareAndSwap(false, true) {
					e.srv.RederiveTotalBytes(context.Background()) // another instance, between scan and correction
				}
			}
			e.srv.RederiveTotalBytes(context.Background())
			if n := totalCounter(t, e); n != 64+drift {
				t.Fatalf("re-derived %d, want %d", n, 64+drift)
			}
			// A later run finds nothing to correct, and corrects new drift.
			sr := secretRec{Ciphertext: make([]byte, 7), OneTime: true, CreatedAt: time.Now()}
			if err := e.st.Create(context.Background(), store.Record{Kind: store.KindSecret, ID: "!later", Data: encodeRec(sr),
				ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
				t.Fatal(err)
			}
			drift += 7
			e.srv.RederiveTotalBytes(context.Background())
			if n := totalCounter(t, e); n != 64+drift {
				t.Fatalf("next run: %d, want %d", n, 64+drift)
			}
		})
	}
}

// burnSecret opens a one-time secret, which deletes it and releases its
// bytes.
func burnSecret(t *testing.T, e *env, id string) {
	t.Helper()
	if r := e.do("POST", "/api/secrets/"+id+"/open", nil); r.status != 200 {
		t.Errorf("burn: %d %s", r.status, r.body)
	}
}

// fillerSecrets stores n secrets of 5 bytes directly (no reservation, so
// the counter undercounts them by 5n: drift for the re-derivation to fix).
// Their IDs sort before every generated ID, so SQLite's ID-ordered scan
// visits them first (more than one 1000-row page of them).
func fillerSecrets(t *testing.T, e *env, n int) int64 {
	t.Helper()
	for i := range n {
		sr := secretRec{Ciphertext: make([]byte, 5), OneTime: true, CreatedAt: time.Now()}
		if err := e.st.Create(context.Background(), store.Record{Kind: store.KindSecret, ID: fmt.Sprintf("!filler%06d", i), Data: encodeRec(sr),
			ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	return int64(5 * n)
}

// L3: the re-derivation is exact while secrets are created and deleted
// during its scan, wherever they are relative to the scan's position: a
// secret deleted before the scan reached it used to be released by its
// delete and missing from the sum (counted twice off the counter).
func TestRederiveTotalBytesMidScanChanges(t *testing.T) {
	t.Parallel()

	const fillers = 1100
	cases := map[string]struct {
		// hook runs at the i-th visited record of total (secrets holds
		// the three 64-byte one-time secrets created before the scan);
		// it returns the bytes it adds (+) or removes (-).
		hook func(t *testing.T, e *env, i, total int, secrets []string) int64
	}{
		"delete before the scan's position": {hook: func(t *testing.T, e *env, i, _ int, secrets []string) int64 {
			if i != 1 {
				return 0
			}
			burnSecret(t, e, secrets[0]) // sorts after every filler
			return -64
		}},
		"delete after the scan's position": {hook: func(t *testing.T, e *env, i, total int, secrets []string) int64 {
			if i != total {
				return 0
			}
			burnSecret(t, e, secrets[0]) // visited or the current one
			burnSecret(t, e, secrets[1])
			return -128
		}},
		"create ahead of and behind the scan's position": {hook: func(t *testing.T, e *env, i, total int, _ []string) int64 {
			if i != 1 && i != total {
				return 0
			}
			if r := textSecret(e, 300); r.status != 201 {
				t.Errorf("create: %d %s", r.status, r.body)
			}
			return 300
		}},
		"create and delete during the scan": {hook: func(t *testing.T, e *env, i, total int, _ []string) int64 {
			if i != total/2 {
				return 0
			}
			c := createText(e, true)
			burnSecret(t, e, c.ID)
			return 0
		}},
	}
	for name, mk := range storeBackends() {
		for cname, c := range cases {
			t.Run(name+"/"+cname, func(t *testing.T) {
				t.Parallel()

				st := &scanHooked{Store: mk(t)}
				e := newEnvWith(t, st, func(c *config.Config) { c.Limits.MaxTotalBytes = 1 << 40 })
				want := fillerSecrets(t, e, fillers)
				var secrets []string
				for range 3 {
					secrets = append(secrets, createText(e, true).ID)
					want += 64
				}
				st.visit = func(i int, _ store.Record) { want += c.hook(t, e, i, fillers+3, secrets) }
				e.srv.RederiveTotalBytes(context.Background())
				if n := totalCounter(t, e); n != want {
					t.Fatalf("re-derived %d, want %d", n, want)
				}
			})
		}
	}
}

// L3: a storm of creates and deletes runs through several re-derivations
// (and their scans), and the counter ends exact. Only the instant a scan
// starts is kept clear of requests (gate): one in flight then, reserved but
// not stored yet or deleted but not released yet, is indistinguishable
// from drift (see RederiveTotalBytes).
func TestRederiveTotalBytesStorm(t *testing.T) {
	t.Parallel()

	for name, mk := range storeBackends() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			st := &scanHooked{Store: mk(t)}
			e := newEnvWith(t, st, func(c *config.Config) { c.Limits.MaxTotalBytes = 1 << 40 })
			e.client.Transport = &http.Transport{MaxIdleConnsPerHost: 8}
			want := fillerSecrets(t, e, 1100)

			var gate sync.RWMutex
			var ops atomic.Int64      // storm requests done
			var stormDone atomic.Bool // every storm request done
			var open *sync.Once
			st.before = func() { gate.Lock(); open = &sync.Once{} }
			st.after = func() { open.Do(gate.Unlock) }
			st.visit = func(i int, _ store.Record) {
				if i == 1 {
					open.Do(gate.Unlock) // T has passed: the storm goes on during the scan
				}
				if i%150 == 0 { // let the storm make progress mid-scan
					for n := ops.Load(); ops.Load() < n+3 && !stormDone.Load(); {
						time.Sleep(time.Millisecond)
					}
				}
			}

			var mu sync.Mutex
			live := map[string]int64{}
			var wg sync.WaitGroup
			for w := range 4 {
				wg.Go(func() {
					for j := range 40 {
						gate.RLock()
						size := int64(64 + 37*w + j)
						if r := textSecret(e, int(size)); r.status == 201 {
							var c createSecretResp
							r.json(&c)
							mu.Lock()
							live[c.ID] = size
							mu.Unlock()
						} else {
							t.Errorf("create: %d %s", r.status, r.body)
						}
						gate.RUnlock()
						ops.Add(1)
						if j%2 == 1 { // burn one of the live secrets
							gate.RLock()
							mu.Lock()
							var id string
							for k := range live {
								id = k
								break
							}
							delete(live, id)
							mu.Unlock()
							burnSecret(t, e, id)
							gate.RUnlock()
							ops.Add(1)
						}
					}
				})
			}
			go func() { wg.Wait(); stormDone.Store(true) }()
			runs := 0
			for !stormDone.Load() || runs == 0 {
				e.srv.RederiveTotalBytes(context.Background())
				runs++
			}
			wg.Wait()
			for _, n := range live {
				want += n
			}
			if n := totalCounter(t, e); n != want {
				t.Fatalf("after %d re-derivations: counter %d, want %d", runs, n, want)
			}
		})
	}
}

// W3: a file secret's creator deletes it with the upload token (no read
// receipt needed), e.g. "Start over" after an unfinished upload.
func TestDeleteByUploadToken(t *testing.T) {
	t.Parallel()

	e := newEnv(t, func(c *config.Config) { c.Receipts.Enabled = false; c.Limits.MaxTotalBytes = 1 << 30 })
	c := createFile(t, e, false, 1000)
	if r := e.do("DELETE", "/api/secrets/"+c.ID, nil); r.status != 401 || errCode(r) != "unauthorized" {
		t.Fatalf("no token: %d %s", r.status, r.body)
	}
	if r := e.do("DELETE", "/api/secrets/"+c.ID, nil, "X-Upload-Token", "wrong"); r.status != 404 || errCode(r) != "not_found" {
		t.Fatalf("wrong token: %d %s", r.status, r.body)
	}
	if r := e.do("DELETE", "/api/secrets/"+c.ID, nil, "X-Upload-Token", *c.UploadToken); r.status != 204 {
		t.Fatalf("delete: %d %s", r.status, r.body)
	}
	if q := quotaCounter(t, e.st); q != `{"n":0}` {
		t.Fatalf("released: %s", q)
	}
	if _, err := e.st.Get(context.Background(), store.KindSecret, c.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("still stored: %v", err)
	}
	if r := e.do("DELETE", "/api/secrets/"+c.ID, nil, "X-Upload-Token", *c.UploadToken); r.status != 404 {
		t.Fatalf("again: %d %s", r.status, r.body)
	}
	// Also after the upload (its answer may have been lost): the file goes too.
	payload := make([]byte, 64)
	d := createFile(t, e, false, len(payload))
	if r := e.do("PUT", "/api/secrets/"+d.ID+"/file", payload, "X-Upload-Token", *d.UploadToken); r.status != 204 {
		t.Fatalf("upload: %d", r.status)
	}
	if r := e.do("DELETE", "/api/secrets/"+d.ID, nil, "X-Upload-Token", *d.UploadToken); r.status != 204 {
		t.Fatalf("delete uploaded: %d %s", r.status, r.body)
	}
	if _, _, err := e.blobs.Get(context.Background(), d.ID); err == nil {
		t.Fatal("file kept")
	}
	// A text secret has no upload token.
	txt := createText(e, false)
	if r := e.do("DELETE", "/api/secrets/"+txt.ID, nil, "X-Upload-Token", *c.UploadToken); r.status != 404 {
		t.Fatalf("text secret: %d", r.status)
	}
	// A reply abandoned this way reopens its request.
	cr := createRequest(t, e)
	fr := respondWithFile(t, e, cr.ID, 100)
	if r := e.do("DELETE", "/api/secrets/"+fr.SecretID, nil, "X-Upload-Token", *fr.UploadToken); r.status != 204 {
		t.Fatalf("delete reply: %d %s", r.status, r.body)
	}
	if st := requestState(t, e, cr); st.Status != reqOpen {
		t.Fatalf("request after the reply was deleted: %+v", st)
	}
}
