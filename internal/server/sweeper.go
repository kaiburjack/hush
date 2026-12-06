package server

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/HBTGmbH/hush/internal/blob"
	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/events"
	"github.com/HBTGmbH/hush/internal/store"
)

// RunSweeper periodically removes expired records, deletes their blobs,
// finalises receipts and emits expiry events (every interval); it re-derives
// the max_total_bytes counter hourly and, with files.sweep, runs the file
// sweep every files.sweep_interval (each also once at startup). It blocks
// until ctx is done.
//
// files.sweep only gates the file sweep (SweepOrphanBlobs): record expiry,
// the files deleted with their expiring secrets, quota release, upload
// windows and request settling always run.
func (s *Server) RunSweeper(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	var lastFiles, lastTotal time.Time
	for {
		s.SweepOnce(ctx)
		if s.cfg.Files.Sweep && time.Since(lastFiles) >= s.cfg.Files.SweepInterval.D() {
			s.SweepOrphanBlobs(ctx, config.BlobGrace)
			lastFiles = time.Now()
		}
		if time.Since(lastTotal) > time.Hour {
			s.RederiveTotalBytes(ctx)
			lastTotal = time.Now()
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// SweepOrphanBlobs maintains the stored files. Files are named by a keyed
// hash of their secret ID, so a file cannot be mapped back to its record;
// each keyed file carries its record's expiry instead, and is deleted once
// that expiry plus grace has passed (the record is gone: the sweeper
// deletes a file when its record expires, so these are leftovers, e.g. a
// delete that failed during an outage). A keyed file without a readable
// expiry is deleted once older than limits.max_expiry plus grace.
//
// Files still under their legacy name (the secret ID) are migrated: moved
// to their keyed name with their record's expiry when the record exists,
// deleted as orphans when it does not and they are older than grace. In
// both cases only files older than grace are deleted, so in-flight uploads
// are safe. A run is bounded (maxBlobScan, maxBlobMigrate) and idempotent,
// and safe with several instances at once; it logs counts only.
func (s *Server) SweepOrphanBlobs(ctx context.Context, grace time.Duration) {
	if s.blobs == nil {
		return
	}
	var st blobSweep
	now := time.Now()
	seen := 0
	err := s.blobs.Scan(ctx, now.Add(-grace), func(e blob.Entry) error {
		if seen++; seen > maxBlobScan {
			return errScanCap // bounded: the next hourly run continues
		}
		if e.LegacyID != "" {
			s.sweepLegacyBlob(ctx, e, now, grace, &st)
		} else {
			s.sweepKeyedBlob(ctx, e, now, grace, &st)
		}
		return nil
	})
	if err != nil && !errors.Is(err, errScanCap) && ctx.Err() == nil {
		slog.Error("orphan blob sweep", "err", err)
	}
	if st.migrated+st.orphans+st.expired+st.failed > 0 {
		slog.Info("blob maintenance", "migrated", st.migrated, "legacyOrphansDeleted", st.orphans,
			"expiredDeleted", st.expired, "failed", st.failed)
	}
	if st.err != "" {
		slog.Error("blob maintenance: failures", "count", st.failed, "lastErr", st.err)
	}
}

// blobSweep counts one SweepOrphanBlobs run.
type blobSweep struct {
	migrated, orphans, expired, failed int
	err                                string // the last failure (no IDs or names)
}

func (b *blobSweep) fail(err error, id string) {
	b.failed++
	b.err = scrubID(err, id)
}

// maxBlobMigrate bounds legacy files migrated per run.
var maxBlobMigrate = 10_000

// sweepLegacyBlob migrates a legacy-named file, or deletes it as an orphan.
func (s *Server) sweepLegacyBlob(ctx context.Context, e blob.Entry, now time.Time, grace time.Duration, st *blobSweep) {
	id := e.LegacyID
	rec, err := s.store.Get(ctx, store.KindSecret, id)
	switch {
	case err == nil:
		if st.migrated >= maxBlobMigrate {
			return // the next run continues
		}
		exp := rec.ExpiresAt
		if sr, derr := decodeRec[secretRec](rec); derr == nil {
			exp = finalExpiry(sr, rec)
		}
		// Deleted during the move? (A store failure: keep the file; the
		// orphan sweep removes it after its expiry.)
		gone := func(ctx context.Context) bool {
			_, gerr := s.store.Get(ctx, store.KindSecret, id)
			return errors.Is(gerr, store.ErrNotFound)
		}
		if merr := s.blobs.Migrate(ctx, e, exp, gone); merr != nil {
			st.fail(merr, id)
			return
		}
		st.migrated++
	case errors.Is(err, store.ErrNotFound):
		if !e.Modified.Before(now.Add(-grace)) {
			return // too recent
		}
		if derr := s.blobs.Remove(ctx, e); derr != nil {
			st.fail(derr, id)
			return
		}
		st.orphans++
	default:
		// The store is unhealthy: keep it.
	}
}

// sweepKeyedBlob deletes a keyed file whose stored expiry plus grace has
// passed (or, without a readable expiry, one older than max_expiry plus
// grace).
func (s *Server) sweepKeyedBlob(ctx context.Context, e blob.Entry, now time.Time, grace time.Duration, st *blobSweep) {
	exp, err := s.blobs.Expiry(ctx, e)
	switch {
	case errors.Is(err, blob.ErrNotFound):
		return // deleted meanwhile
	case err != nil:
		st.fail(err, "")
		return
	case !exp.IsZero():
		if !now.After(exp.Add(grace)) {
			return
		}
	case e.Modified.IsZero() || !now.After(e.Modified.Add(s.cfg.Limits.MaxExpiry.D()+grace)):
		return
	}
	if derr := s.blobs.Remove(ctx, e); derr != nil {
		st.fail(derr, "")
		return
	}
	st.expired++
}

// maxBlobScan bounds one pass over the blob store (orphan sweep): every
// loop over stored data is bounded (L7).
var maxBlobScan = 1_000_000

var errScanCap = errors.New("blob scan cap reached")

// RederiveTotalBytes recomputes the limits.max_total_bytes counter from
// the stored secret records (expired-but-unswept ones included: the
// sweeper releases those): each counts its text and declared file size,
// exactly what its create reserved and its deletion releases (neither
// changes while the secret lives).
//
// Secrets keep being created and deleted meanwhile, so the store reads
// the counter and the records as of one instant T (store.SnapshotScanner:
// SQLite's read transaction, the in-memory store's lock, Redis's scan
// marks; none blocks writes for the scan), and the counter's error at T,
// sum - counter, is added to it as an increment: the reservations and
// releases made after T stay counted, once. What it cannot tell from drift
// is an operation straddling T: a secret reserved before T but stored
// after it, or deleted before T but released after it (the gap between two
// store calls of one request), is miscounted by its size until the next
// run. A store that cannot scan keeps the counter as it is.
//
// The correction is applied after the scan has ended (on Redis, after its
// lease: another instance may then scan too, still reading the counter
// without this correction, and compute the same one). So the counter
// counts the corrections applied (R), and one applies only if R is what
// its scan read: of two corrections computed from one uncorrected state,
// the second is dropped (the next run makes up for any real drift).
func (s *Server) RederiveTotalBytes(ctx context.Context) {
	ss, ok := s.store.(store.SnapshotScanner)
	if !ok || s.cfg.Limits.MaxTotalBytes <= 0 {
		return
	}
	var sum int64
	seen := 0
	ref, found, err := ss.ScanSnapshot(ctx, store.KindQuota, totalBytesID, store.KindSecret, func(rec store.Record) error {
		if seen++; seen > maxRecordScan {
			return errScanCap
		}
		// Corrupt: size unknown, not counted.
		if sr, derr := decodeRec[secretRec](rec); derr == nil {
			sum += secretBytes(sr)
		}
		return nil
	})
	var before, applied int64
	if err == nil && found {
		var q *quotaRec
		if q, err = decodeRec[quotaRec](ref); err == nil {
			before, applied = q.N, q.R
		}
	}
	switch {
	case errors.Is(err, errScanCap):
		slog.Warn("re-derive total bytes: too many records to count in one pass; counter kept")
		return
	case errors.Is(err, store.ErrScanBusy):
		slog.Info("re-derive total bytes: another instance is re-deriving; skipped")
		return
	case err != nil:
		if ctx.Err() == nil {
			slog.Error("re-derive total bytes", "err", err)
		}
		return
	}
	delta := sum - before
	if delta == 0 {
		return
	}
	_, err = updateTyped(ctx, s.store, store.KindQuota, totalBytesID, func(cur *quotaRec, _ store.Record) (*quotaRec, *time.Time, error) {
		if cur.R != applied {
			return nil, nil, errSkip // corrected since the scan's instant
		}
		cur.N, cur.R = max(cur.N+delta, 0), cur.R+1
		return cur, nil, nil
	})
	if errors.Is(err, store.ErrNotFound) && delta > 0 {
		// Missing at T and still: nothing reserved or released since.
		err = s.store.Create(ctx, store.Record{Kind: store.KindQuota, ID: totalBytesID, Data: encodeRec(quotaRec{N: delta, R: applied + 1}),
			ExpiresAt: time.Now().Add(totalBytesTTL)})
	}
	switch {
	case err == nil:
		slog.Info("max_total_bytes counter re-derived", "drift", -delta)
	case errors.Is(err, errSkip):
		slog.Info("re-derive total bytes: another instance corrected the counter meanwhile; skipped")
	case errors.Is(err, store.ErrExists) || errors.Is(err, store.ErrNotFound):
		// Created or removed meanwhile: the next run corrects it.
	default:
		slog.Error("re-derive total bytes", "err", err)
	}
}

// totalCounter reads the max_total_bytes counter (0 when it does not exist).
func (s *Server) totalCounter(ctx context.Context) (int64, error) {
	rec, err := s.store.Get(ctx, store.KindQuota, totalBytesID)
	if errors.Is(err, store.ErrNotFound) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	q, err := decodeRec[quotaRec](rec)
	if err != nil {
		return 0, err
	}
	return q.N, nil
}

// maxRecordScan bounds the records one re-derivation reads (L7).
var maxRecordScan = 1_000_000

// reopenRequest reopens a request whose file reply never finished
// uploading (limits.upload_window passed, or the reply expired):
// the reply is gone, and the requester's link accepts a new response with
// the same key.
func (s *Server) reopenRequest(ctx context.Context, id, secretID string) {
	err := s.retryDetached(ctx, func(ctx context.Context) error {
		_, err := updateTyped(ctx, s.store, store.KindRequest, id, func(cur *requestRec, _ store.Record) (*requestRec, *time.Time, error) {
			if cur.Status != reqFulfilling || cur.ResponseSecretID != secretID {
				return nil, nil, errSkip
			}
			cur.Status, cur.ResponseSecretID, cur.EphemeralKey, cur.FulfilledAt, cur.ReplyStored = reqOpen, "", nil, nil, false
			return cur, nil, nil
		})
		return err
	})
	switch {
	case err == nil:
		s.bus.Emit(ctx, events.Event{Type: events.RequestReopened, Actor: "system", RequestID: id,
			Details: map[string]any{"reason": "reply_upload_timeout"}})
	case errors.Is(err, errSkip) || errors.Is(err, store.ErrNotFound):
	default:
		slog.Error("reopen request after an unfinished file reply", "request", events.Fingerprint(id), "err", scrubID(err, id))
	}
}

func (s *Server) SweepOnce(ctx context.Context) {
	const batch = 500
	for {
		recs, err := s.store.Sweep(ctx, store.Now(), batch)
		if err != nil {
			if ctx.Err() == nil {
				slog.Error("sweep", "err", err)
			}
			return
		}
		for _, rec := range recs {
			s.expired(ctx, rec)
		}
		if len(recs) < batch {
			return
		}
	}
}

func (s *Server) expired(ctx context.Context, rec store.Record) {
	switch rec.Kind {
	case store.KindSecret:
		sr, err := decodeRec[secretRec](rec)
		if err != nil {
			// Corrupt (see quarantine): its size is unknown, so only the
			// blob goes; the hourly re-derivation fixes the byte counter.
			if s.blobs != nil {
				if derr := s.blobs.Delete(ctx, rec.ID); derr != nil {
					slog.Error("sweep blob", "secret", events.Fingerprint(rec.ID), "err", scrubID(derr, rec.ID))
				}
			}
			return
		}
		if sr.HasFile && s.blobs != nil {
			if err := s.blobs.Delete(ctx, rec.ID); err != nil {
				slog.Error("sweep blob", "secret", events.Fingerprint(rec.ID), "err", scrubID(err, rec.ID))
			}
		}
		s.releaseSecret(ctx, sr)
		// A one-time file whose download consumed the claim but whose
		// final delete failed: burned, not expired.
		burned := sr.FileState == fileClaimed && sr.ClaimHash == nil
		reason, final := events.ReasonExpired, statusExpired
		if burned {
			reason, final = events.ReasonBurned, statusBurned
		}
		s.updateReceipt(ctx, sr.ReceiptID, func(rr *receiptRec) {
			if rr.Status == statusPending || rr.Status == statusViewed {
				rr.Status = final
			}
		})
		s.bus.Emit(ctx, events.Event{Type: events.SecretDeleted, Actor: "system", SecretID: rec.ID, RequestID: sr.RequestID,
			Details: map[string]any{"reason": reason}})
		if sr.RequestID != "" && sr.HasFile && (sr.FileState == filePending || sr.FileState == fileUploading) {
			s.reopenRequest(ctx, sr.RequestID, rec.ID)
		}
	case store.KindRequest:
		rq, err := decodeRec[requestRec](rec)
		if err == nil && rq.Status == reqOpen {
			s.bus.Emit(ctx, events.Event{Type: events.RequestExpired, Actor: "system", RequestID: rec.ID})
		}
	case store.KindReceipt, store.KindRevokedSession, store.KindMailCap, store.KindQuota, store.KindMeta:
		// Nothing to announce. No default: the exhaustive linter flags a
		// new kind here until its expiry is handled.
	}
}
