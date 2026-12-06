package server

import (
	"bytes"
	"context"
	"fmt"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/store"
)

func fileSecret(e *env, size int, hdr ...string) (resp, createSecretResp) {
	r := e.do("POST", "/api/secrets", map[string]any{"ciphertext": envelope(false, 64), "expiresIn": 3600, "hasFile": true, "fileSize": size}, hdr...)
	var c createSecretResp
	if r.status == 201 {
		r.json(&c)
	}
	return r, c
}

func totalCounter(t *testing.T, e *env) int64 {
	t.Helper()
	rec, err := e.st.Get(context.Background(), store.KindQuota, totalBytesID)
	if err != nil {
		return 0
	}
	q, _ := decodeRec[quotaRec](rec)
	return q.N
}

// L4: limits.max_total_bytes -> 507; deleting or expiring releases bytes;
// the sweeper re-derives the counter.
func TestMaxTotalBytes(t *testing.T) {
	// Not parallel: pins the global store.Now clock.
	e := newEnv(t, func(c *config.Config) { c.Limits.MaxTotalBytes = 1000; c.Limits.BytesPerIPPerHour = 0 })
	r, a := fileSecret(e, 600)
	if r.status != 201 {
		t.Fatalf("first: %d %s", r.status, r.body)
	}
	if r2, _ := fileSecret(e, 600); r2.status != 507 || errCode(r2) != "storage_full" {
		t.Fatalf("over the total: %d %s", r2.status, r2.body)
	}
	// Revoking releases the bytes.
	if r2 := e.do("DELETE", "/api/receipts", nil, "X-Receipt-Token", *a.ReceiptToken); r2.status != 204 {
		t.Fatalf("revoke: %d", r2.status)
	}
	if n := totalCounter(t, e); n != 0 {
		t.Fatalf("counter after revoke = %d", n)
	}
	r, b := fileSecret(e, 600)
	if r.status != 201 {
		t.Fatalf("after release: %d", r.status)
	}
	if r := e.do("PUT", "/api/secrets/"+b.ID+"/file", bytes.Repeat([]byte{7}, 600), "X-Upload-Token", *b.UploadToken); r.status != 204 {
		t.Fatalf("upload: %d %s", r.status, r.body)
	}
	// Drift heals: the sweeper re-derives the counter from stored blobs.
	if err := e.srv.addCounter(context.Background(), totalBytesID, 300, 0, totalBytesTTL); err != nil {
		t.Fatal(err)
	}
	e.srv.RederiveTotalBytes(context.Background())
	if n := totalCounter(t, e); n != 600+64 { // the file and its 64-byte envelope
		t.Fatalf("re-derived counter = %d, want 664", n)
	}
	// Expiry releases the bytes.
	setNow(t, time.Now().Add(2*time.Hour))
	e.srv.SweepOnce(context.Background())
	if n := totalCounter(t, e); n != 0 {
		t.Fatalf("counter after expiry = %d", n)
	}
}

// L4: limits.bytes_per_ip_per_hour per client address, and the same budget
// per signed-in owner across addresses.
func TestBytesPerIPAndOwnerPerHour(t *testing.T) {
	t.Parallel()

	ip := newEnv(t, func(c *config.Config) { c.Limits.BytesPerIPPerHour = 1000 })
	if r, _ := fileSecret(ip, 600); r.status != 201 {
		t.Fatalf("first: %d %s", r.status, r.body)
	}
	if r, _ := fileSecret(ip, 600); r.status != 429 || errCode(r) != "quota_exceeded" {
		t.Fatalf("same client over quota: %d %s", r.status, r.body)
	}
	if r, _ := fileSecret(ip, 200); r.status != 201 { // 664 + 264 (file + envelope) <= 1000
		t.Fatalf("refusal must not stay charged: %d %s", r.status, r.body)
	}

	// Owner budget: alice already used 900 bytes this hour (e.g. from another
	// address); her next upload is refused, bob's isn't.
	e, _ := parityEnv(t, func(c *config.Config) { c.Limits.BytesPerIPPerHour = 1000 })
	alice := e.signedIn(t, "alice@example.com")
	owner := loadSecret(t, e, mustCreate(t, alice, nil).ID).OwnerID
	if owner == "" {
		t.Fatal("no owner id")
	}
	if err := e.srv.addCounter(context.Background(), e.srv.quotaKey("owner", owner), 900, 1000, time.Hour); err != nil {
		t.Fatal(err)
	}
	if r, _ := fileSecret(alice, 200); r.status != 429 {
		t.Fatalf("owner over quota: %d %s", r.status, r.body)
	}
	if r, _ := fileSecret(e.signedIn(t, "bob@example.com"), 200); r.status != 201 {
		t.Fatalf("other owner (same address) refused: %d %s", r.status, r.body)
	}
}

// L4: live secrets / open requests per owner.
func TestMaxLivePerOwner(t *testing.T) {
	t.Parallel()

	e, _ := parityEnv(t, func(c *config.Config) {
		c.Limits.MaxLiveSecretsPerOwner, c.Limits.MaxLiveRequestsPerOwner = 2, 1
	})
	alice := e.signedIn(t, "alice@example.com")
	a := mustCreate(t, alice, map[string]any{"oneTime": false})
	mustCreate(t, alice, nil)
	if r := alice.do("POST", "/api/secrets", secretBody(nil)); r.status != 429 || errCode(r) != "quota_exceeded" {
		t.Fatalf("third live secret: %d %s", r.status, r.body)
	}
	if r := alice.do("DELETE", "/api/me/secrets/"+a.ID, nil); r.status != 204 {
		t.Fatalf("revoke: %d", r.status)
	}
	mustCreate(t, alice, nil) // revoked ones no longer count
	// Other owners have their own budget; anonymous creation is unaffected.
	mustCreate(t, e.signedIn(t, "bob@example.com"), nil)

	if r := alice.do("POST", "/api/requests", map[string]any{"publicKey": requestKey(), "replyVerifier": replyVerifier(), "expiresIn": 3600, "responseExpiresIn": 3600}); r.status != 201 {
		t.Fatalf("first request: %d %s", r.status, r.body)
	}
	if r := alice.do("POST", "/api/requests", map[string]any{"publicKey": requestKey(), "replyVerifier": replyVerifier(), "expiresIn": 3600, "responseExpiresIn": 3600}); r.status != 429 {
		t.Fatalf("second open request: %d", r.status)
	}
}

// L4: files.min_free_bytes (disk driver, statfs).
func TestMinFreeBytes(t *testing.T) {
	t.Parallel()

	e := newEnv(t, func(c *config.Config) { c.Files.MinFreeBytes = 1 << 62 })
	if r, _ := fileSecret(e, 100); r.status != 507 {
		t.Fatalf("below min_free_bytes: %d %s", r.status, r.body)
	}
	e2 := newEnv(t, func(c *config.Config) { c.Files.MinFreeBytes = 1 })
	if r, _ := fileSecret(e2, 100); r.status != 201 {
		t.Fatalf("plenty of space: %d %s", r.status, r.body)
	}
}

// fullStore refuses writes like Redis at maxmemory with noeviction.
type fullStore struct{ store.Store }

func (fullStore) Create(context.Context, store.Record) error {
	return fmt.Errorf("%w: OOM command not allowed when used memory > 'maxmemory'", store.ErrStorageFull)
}

// L4: a store that is full (Redis OOM) answers 507 with a clear message.
func TestStorageFullIs507(t *testing.T) {
	t.Parallel()

	e := newEnvWith(t, fullStore{store.NewMemory()}, nil)
	r := e.do("POST", "/api/secrets", secretBody(nil))
	if r.status != 507 || errCode(r) != "storage_full" {
		t.Fatalf("secret: %d %s", r.status, r.body)
	}
	r = e.do("POST", "/api/requests", map[string]any{"publicKey": requestKey(), "replyVerifier": replyVerifier(), "expiresIn": 3600, "responseExpiresIn": 3600})
	if r.status != 507 {
		t.Fatalf("request: %d %s", r.status, r.body)
	}
}

// A refund lands only in the hourly window that was charged: once that
// window has ended (its counter expired, and the next charge started a new
// one), the refund is dropped. Counter IDs carry no window, so it used to
// be taken off the next window's count.
func TestHourlyRefundStaysInItsWindow(t *testing.T) {
	t.Parallel()

	for name, mk := range storeBackends() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			e := newEnvWith(t, mk(t), func(c *config.Config) { c.Limits.BytesPerIPPerHour = 1000 })
			req := httptest.NewRequestWithContext(t.Context(), "POST", "/api/secrets", nil)
			req.RemoteAddr = "192.0.2.7:4321"
			id := e.srv.quotaKey("ip", limitKey(e.srv.clientIP(req)))
			hourly := func() int64 {
				rec, err := e.st.Get(context.Background(), store.KindQuota, id)
				if err != nil {
					t.Fatal(err)
				}
				q, err := decodeRec[quotaRec](rec)
				if err != nil {
					t.Fatal(err)
				}
				return q.N
			}
			reserve := func(n int64) *reservation {
				res, status, code, msg := e.srv.reserveBytes(req, "", n, 0)
				if status != 0 {
					t.Fatalf("reserve: %d %s %s", status, code, msg)
				}
				return res
			}

			// Same window: refunded.
			e.srv.refund(context.Background(), reserve(300))
			if n := hourly(); n != 0 {
				t.Fatalf("after a refund in the same window: %d", n)
			}

			// The window ends before the refund: the next window's counter
			// (here 200 bytes charged by someone else) keeps its count.
			res := reserve(300)
			if _, err := e.st.Delete(context.Background(), store.KindQuota, id); err != nil {
				t.Fatal(err)
			}
			if err := e.st.Create(context.Background(), store.Record{Kind: store.KindQuota, ID: id, Data: encodeRec(quotaRec{N: 200}),
				ExpiresAt: time.Now().Add(time.Hour + time.Minute)}); err != nil {
				t.Fatal(err)
			}
			e.srv.refund(context.Background(), res)
			if n := hourly(); n != 200 {
				t.Fatalf("the refund landed in the next window: %d, want 200", n)
			}
			// A charge in this window is refunded into it.
			e.srv.refund(context.Background(), reserve(100))
			if n := hourly(); n != 200 {
				t.Fatalf("after a refund in the new window: %d, want 200", n)
			}
		})
	}
}
