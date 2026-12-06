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
	for range 3 {
		_, err := updateTyped(ctx, s.store, store.KindQuota, id, func(cur *quotaRec, _ store.Record) (*quotaRec, *time.Time, error) {
			if delta > 0 && limit > 0 && cur.N+delta > limit {
				return nil, nil, errQuota
			}
			cur.N = max(cur.N+delta, 0)
			return cur, nil, nil
		})
		if !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if delta <= 0 {
			return nil
		}
		if limit > 0 && delta > limit {
			return errQuota
		}
		err = s.store.Create(ctx, store.Record{Kind: store.KindQuota, ID: id, Data: encodeRec(quotaRec{N: delta}), ExpiresAt: time.Now().Add(ttl)})
		if !errors.Is(err, store.ErrExists) {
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

// reserveBytes charges a new secret's text and declared file size against
// every byte quota, and checks free disk space for the file. On failure
// nothing stays charged; the returned status/code/message describe the
// refusal.
func (s *Server) reserveBytes(r *http.Request, ownerID string, textBytes, fileBytes int64) (int, string, string) {
	ctx := r.Context()
	l := s.cfg.Limits
	size := textBytes + fileBytes
	if fileBytes > 0 {
		if err := s.checkFreeSpace(fileBytes); err != nil {
			return http.StatusInsufficientStorage, "storage_full", "not enough free storage for this file; try again later"
		}
	}
	if size <= 0 {
		return 0, "", ""
	}
	var charged []string
	undo := func() {
		for _, id := range charged {
			if err := s.addCounter(context.WithoutCancel(ctx), id, -size, 0, time.Hour); err != nil {
				slog.Error("quota release", "err", err)
			}
		}
	}
	if n := l.BytesPerIPPerHour; n > 0 {
		keys := []string{s.quotaKey("ip", limitKey(s.clientIP(r)))}
		if ownerID != "" {
			keys = append(keys, s.quotaKey("owner", ownerID))
		}
		for _, id := range keys {
			if err := s.addCounter(ctx, id, size, n, time.Hour); err != nil {
				undo()
				if errors.Is(err, errQuota) {
					s.emit(r, events.Event{Type: events.AccessDenied, Details: map[string]any{"reason": "byte_quota", "path": r.URL.Path}}) //nolint:contextcheck // emit derives its context from r
					return http.StatusTooManyRequests, "quota_exceeded", "storage quota for this hour reached (limits.bytes_per_ip_per_hour)"
				}
				return s.storeStatus(r, err)
			}
			charged = append(charged, id)
		}
	}
	if n := l.MaxTotalBytes; n > 0 {
		if err := s.addCounter(ctx, totalBytesID, size, n, totalBytesTTL); err != nil {
			undo()
			if errors.Is(err, errQuota) {
				if ok, n := s.totalFullLog.Allow(time.Now()); ok {
					slog.Warn("limits.max_total_bytes reached: refusing new secrets", "suppressed", n)
				}
				return http.StatusInsufficientStorage, "storage_full", "storage is full; try again later"
			}
			return s.storeStatus(r, err)
		}
	}
	return 0, "", ""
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
