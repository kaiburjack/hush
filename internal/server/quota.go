package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/HBTGmbH/hush/internal/blob"
	"github.com/HBTGmbH/hush/internal/events"
	"github.com/HBTGmbH/hush/internal/store"
)

// ---- L4: storage quotas ----
//
// limits.max_total_bytes: one counter record (KindQuota "total-bytes") of
// every stored secret's bytes: its encrypted text (envelope) plus the
// declared size of its file, reserved when the secret is created and
// released when it is deleted (burn, revoke, expiry). The sweeper
// re-derives it hourly from the stored records and blobs, so drift (a crash
// between a delete and its release) heals.
//
// limits.bytes_per_ip_per_hour: the same bytes per client (IPv4 address or
// IPv6 /64) and, separately, per signed-in owner or API token, in a fixed
// one-hour window (KindQuota, keyed by HMAC, never the address).
// limits.bytes_per_ipv6_48_per_hour: the same for all clients in one IPv6
// /48 together. A create that fails after charging refunds them all.
//
// limits.max_live_secrets_per_owner / max_live_requests_per_owner: an
// owner's unexpired secrets / open requests.
//
// files.min_free_bytes (disk driver): uploads that would leave less free
// space are refused.

const totalBytesID = "total-bytes"

// totalBytesTTL: the total counter never expires in practice.
const totalBytesTTL = 100 * 365 * 24 * time.Hour

type quotaRec struct {
	N int64 `json:"n"`
	// R counts the re-derivations applied to the total counter: a
	// correction applies only if R is still what its scan read, so the
	// same correction never lands twice (RederiveTotalBytes).
	R int64 `json:"r,omitempty"`
}

var (
	errQuota       = errors.New("quota exceeded")
	errStorageFull = errors.New("storage full")
)

// addCounter atomically adds delta to the counter (KindQuota, id), refusing
// with errQuota when the result would exceed limit (limit <= 0: no limit,
// delta < 0 never refused; the counter never goes below 0). A missing
// counter is created with the given lifetime.
func (s *Server) addCounter(ctx context.Context, id string, delta, limit int64, ttl time.Duration) error {
	return s.addWindowed(ctx, id, delta, limit, ttl, nil)
}

// addWindowed is addCounter for a counter of fixed windows (an hourly
// quota: the counter expires at the end of its window, and the next charge
// starts a new one). A window is identified by its end (the counter
// record's expiry, Unix ms). With window non-nil, a zero *window charges
// the current window and stores it in *window; a non-zero one changes only
// that window's counter, so a refund never lands in a later window (it is
// dropped once its window has ended: that count is gone anyway).
func (s *Server) addWindowed(ctx context.Context, id string, delta, limit int64, ttl time.Duration, window *int64) error {
	for range 3 {
		var at int64
		_, err := updateTyped(ctx, s.store, store.KindQuota, id, func(cur *quotaRec, rec store.Record) (*quotaRec, *time.Time, error) {
			at = rec.ExpiresAt.UnixMilli()
			if window != nil && *window != 0 && at != *window {
				return nil, nil, errSkip // a later window
			}
			if delta > 0 && limit > 0 && cur.N+delta > limit {
				return nil, nil, errQuota
			}
			cur.N = max(cur.N+delta, 0)
			return cur, nil, nil
		})
		if errors.Is(err, errSkip) {
			return nil
		}
		if !errors.Is(err, store.ErrNotFound) {
			if err == nil && window != nil {
				*window = at
			}
			return err
		}
		if delta <= 0 || (window != nil && *window != 0) {
			return nil
		}
		if limit > 0 && delta > limit {
			return errQuota
		}
		exp := time.Now().Add(ttl)
		err = s.store.Create(ctx, store.Record{Kind: store.KindQuota, ID: id, Data: encodeRec(quotaRec{N: delta}), ExpiresAt: exp})
		if !errors.Is(err, store.ErrExists) {
			if err == nil && window != nil {
				*window = exp.UnixMilli()
			}
			return err
		}
	}
	return errors.New("quota counter contention")
}

func (s *Server) quotaKey(scope, v string) string {
	key, _ := s.piiKey("quota", scope)
	m := hmac.New(sha256.New, key)
	m.Write([]byte(v))
	return scope + ":" + hex.EncodeToString(m.Sum(nil)[:16])
}

// reservation is what reserveBytes charged for one new secret: size bytes
// on each hourly counter in hourly (in the window it was charged to) and,
// when total is set, on max_total_bytes.
type reservation struct {
	hourly []hourlyCharge
	size   int64
	total  bool
}

// hourlyCharge is a charge to an hourly counter: its ID and window (see
// addWindowed).
type hourlyCharge struct {
	id     string
	window int64
}

// refund returns a reservation whose secret was not stored (a store
// error, a failed receipt, a lost reply race): the hourly counters and the
// total. A secret that was stored and is deleted later releases only the
// total (releaseSecret): the hourly quotas count what was sent.
func (s *Server) refund(ctx context.Context, res *reservation) {
	if res == nil {
		return
	}
	ctx = context.WithoutCancel(ctx)
	for _, c := range res.hourly {
		// Into the window charged only: a window that has ended since
		// counts nothing any more, and the next one never had this charge.
		if err := s.addWindowed(ctx, c.id, -res.size, 0, time.Hour, &c.window); err != nil {
			slog.ErrorContext(ctx, "quota refund", "err", err)
		}
	}
	if res.total {
		s.releaseBytes(ctx, res.size)
	}
}

// hourlyQuotas lists the hourly byte counters a create from r by ownerID
// is charged to, with their limits: the client (IPv4 address or IPv6 /64)
// and the signed-in owner (limits.bytes_per_ip_per_hour), and the client's
// IPv6 /48 (limits.bytes_per_ipv6_48_per_hour).
func (s *Server) hourlyQuotas(r *http.Request, ownerID string) (ids []string, limits []int64) {
	l := s.cfg.Limits
	ip := s.clientIP(r)
	if n := l.BytesPerIPPerHour; n > 0 {
		ids, limits = append(ids, s.quotaKey("ip", limitKey(ip))), append(limits, n)
		if ownerID != "" {
			ids, limits = append(ids, s.quotaKey("owner", ownerID)), append(limits, n)
		}
	}
	if n := l.BytesPerIPv6PrefixPerHour; n > 0 {
		if pk := prefixKey(ip, false); pk != "" { // IPv6 only
			ids, limits = append(ids, s.quotaKey("ip48", pk)), append(limits, n)
		}
	}
	return ids, limits
}

// reserveBytes charges a new secret's text and declared file size against
// every byte quota, and checks free disk space for the file. On failure
// nothing stays charged and the returned status/code/message describe the
// refusal; on success the reservation is returned for refund.
func (s *Server) reserveBytes(r *http.Request, ownerID string, textBytes, fileBytes int64) (*reservation, int, string, string) {
	ctx := r.Context()
	size := textBytes + fileBytes
	if fileBytes > 0 {
		if err := s.checkFreeSpace(fileBytes); err != nil {
			return nil, http.StatusInsufficientStorage, "storage_full", "not enough free storage for this file; try again later"
		}
	}
	res := &reservation{size: size}
	if size <= 0 {
		return res, 0, "", ""
	}
	ids, limits := s.hourlyQuotas(r, ownerID)
	for i, id := range ids {
		var window int64
		if err := s.addWindowed(ctx, id, size, limits[i], time.Hour, &window); err != nil {
			s.refund(ctx, res)
			if errors.Is(err, errQuota) {
				s.emit(r, events.Event{Type: events.AccessDenied, Details: map[string]any{"reason": "byte_quota", "path": r.URL.Path}}) //nolint:contextcheck // emit derives its context from r
				setting := "limits.bytes_per_ip_per_hour"
				if strings.HasPrefix(id, "ip48:") {
					setting = "limits.bytes_per_ipv6_48_per_hour"
				}
				return nil, http.StatusTooManyRequests, "quota_exceeded", "storage quota for this hour reached (" + setting + ")"
			}
			st, code, msg := s.storeStatus(r, err)
			return nil, st, code, msg
		}
		res.hourly = append(res.hourly, hourlyCharge{id: id, window: window})
	}
	if n := s.cfg.Limits.MaxTotalBytes; n > 0 {
		if err := s.addCounter(ctx, totalBytesID, size, n, totalBytesTTL); err != nil {
			s.refund(ctx, res)
			if errors.Is(err, errQuota) {
				if ok, n := s.totalFullLog.Allow(time.Now()); ok {
					slog.Warn("limits.max_total_bytes reached: refusing new secrets", "suppressed", n)
				}
				return nil, http.StatusInsufficientStorage, "storage_full", "storage is full; try again later"
			}
			st, code, msg := s.storeStatus(r, err)
			return nil, st, code, msg
		}
		res.total = true
	}
	return res, 0, "", ""
}

// secretBytes is what a secret counts against the byte quotas: its
// encrypted text and its declared file size.
func secretBytes(sr *secretRec) int64 {
	n := int64(len(sr.Ciphertext))
	if sr.HasFile {
		n += sr.FileSize
	}
	return n
}

// releaseSecret returns a deleted secret's bytes to max_total_bytes.
func (s *Server) releaseSecret(ctx context.Context, sr *secretRec) {
	s.releaseBytes(ctx, secretBytes(sr))
}

// releaseBytes returns bytes to max_total_bytes.
func (s *Server) releaseBytes(ctx context.Context, size int64) {
	if s.cfg.Limits.MaxTotalBytes <= 0 || size <= 0 {
		return
	}
	if err := s.addCounter(context.WithoutCancel(ctx), totalBytesID, -size, 0, totalBytesTTL); err != nil {
		slog.Error("quota release", "err", err)
	}
}

// checkFreeSpace enforces files.min_free_bytes for stores on a local disk.
func (s *Server) checkFreeSpace(size int64) error {
	min := s.cfg.Files.MinFreeBytes
	fs, ok := s.blobs.(blob.FreeSpacer)
	if min <= 0 || !ok {
		return nil
	}
	free, err := fs.FreeBytes()
	if err != nil {
		return nil //nolint:nilerr // unknown free space must not block uploads
	}
	if free < uint64(min)+uint64(max(size, 0)) { //nolint:gosec // G115: both non-negative
		slog.Warn("files.min_free_bytes reached: refusing file uploads", "free", free)
		return errStorageFull
	}
	return nil
}

// storeStatus maps a store error to a response (see storeFailure).
func (s *Server) storeStatus(r *http.Request, err error) (int, string, string) {
	if errors.Is(err, store.ErrStorageFull) {
		return http.StatusInsufficientStorage, "storage_full", "storage is full; try again later"
	}
	if !s.clientGone(r, err) {
		s.logStoreUnavailable(r.Context(), err)
	}
	return http.StatusServiceUnavailable, "unavailable", "storage is temporarily unavailable; try again shortly"
}

// liveCap enforces max_live_secrets_per_owner / max_live_requests_per_owner.
// The owner index is counted first (cheap; it may include expired-but-
// unswept records and receipts kept for retention); only when that reaches
// the cap are the records read to count the live ones exactly.
func (s *Server) liveCap(ctx context.Context, kind store.Kind, owner string, limit int, live func(store.Record) bool) (bool, error) {
	if limit <= 0 || owner == "" {
		return true, nil
	}
	indexed := -1
	if oc, ok := s.store.(store.OwnerCounter); ok {
		n, err := oc.CountByOwner(ctx, kind, owner)
		if err != nil {
			return false, err
		}
		if n < limit {
			return true, nil
		}
		indexed = n
	}
	recs, err := s.store.ListByOwner(ctx, kind, owner)
	if err != nil {
		return false, err
	}
	n := 0
	if indexed > len(recs) && len(recs) >= store.ListLimit {
		// The list is bounded (L7): count the records beyond it as live
		// (conservative; the sweeper removes expired ones).
		n = indexed - len(recs)
	}
	for _, rec := range recs {
		if live(rec) {
			n++
		}
	}
	return n < limit, nil
}

func liveReceipt(rec store.Record) bool {
	rr, err := decodeRec[receiptRec](rec)
	return err == nil && store.Now().Before(rr.SecretExpiresAt) && (rr.Status == statusPending || rr.Status == statusViewed)
}

func liveRequest(rec store.Record) bool {
	rq, err := decodeRec[requestRec](rec)
	return err == nil && rq.effectiveStatus() == reqOpen
}

// ownerQuota answers 429 when the owner has too many live records.
func (s *Server) ownerQuota(w http.ResponseWriter, r *http.Request, kind store.Kind, owner string) bool {
	limit, live, what := s.cfg.Limits.MaxLiveSecretsPerOwner, liveReceipt, "secrets"
	if kind == store.KindRequest {
		limit, live, what = s.cfg.Limits.MaxLiveRequestsPerOwner, liveRequest, "open requests"
	}
	idx := store.KindReceipt // secrets are indexed by owner through their receipts only
	if kind == store.KindRequest {
		idx = store.KindRequest
	}
	ok, err := s.liveCap(r.Context(), idx, owner, limit, live)
	if err != nil {
		s.storeFailure(w, r, err)
		return false
	}
	if !ok {
		s.emit(r, events.Event{Type: events.AccessDenied, Details: map[string]any{"reason": "live_quota", "path": r.URL.Path}}) //nolint:contextcheck // emit derives its context from r
		apiError(w, http.StatusTooManyRequests, "quota_exceeded", "you have too many live "+what+" (limit "+strconv.Itoa(limit)+"); revoke or let some expire")
		return false
	}
	return true
}
