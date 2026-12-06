package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/HBTGmbH/hush/internal/auth"
	"github.com/HBTGmbH/hush/internal/events"
	"github.com/HBTGmbH/hush/internal/hushcrypto"
	"github.com/HBTGmbH/hush/internal/store"
)

// ---- read receipts ----

type receiptResp struct {
	ID            string     `json:"id,omitempty"`
	SecretID      string     `json:"secretId"`
	CreatedAt     time.Time  `json:"createdAt"`
	ExpiresAt     time.Time  `json:"expiresAt"`
	OneTime       bool       `json:"oneTime"`
	HasFile       bool       `json:"hasFile"`
	Status        string     `json:"status"`
	Views         int        `json:"views"`
	FirstViewedAt *time.Time `json:"firstViewedAt"`
	LastViewedAt  *time.Time `json:"lastViewedAt"`
	Restricted    bool       `json:"restricted"`
	ViewerEmail   *string    `json:"viewerEmail"`
	AccessMethod  *string    `json:"accessMethod"`
	// CodesExhausted: no more email codes can be sent for this restricted
	// secret (lifetime limit reached); the recipient must sign in or the
	// sender must share it again.
	CodesExhausted bool `json:"codesExhausted"`
}

func (s *Server) toReceiptResp(id, rid string, rr *receiptRec) receiptResp {
	out := toReceiptResp(id, rr)
	out.Restricted = rr.Restricted
	out.AccessMethod = strPtr(rr.AccessMethod)
	out.CodesExhausted = rr.CodesExhausted
	if rr.Viewer != nil {
		var v viewerPII
		if err := s.openPII(string(store.KindReceipt), rid, rr.Viewer, &v); err == nil {
			out.ViewerEmail = strPtr(v.Email)
		}
	}
	return out
}

func toReceiptResp(id string, rr *receiptRec) receiptResp {
	st := rr.Status
	if (st == statusPending || st == statusViewed) && !time.Now().Before(rr.SecretExpiresAt) {
		st = statusExpired // the sweeper may not have run yet
	}
	return receiptResp{ID: id, SecretID: rr.SecretID, CreatedAt: rr.CreatedAt, ExpiresAt: rr.SecretExpiresAt,
		OneTime: rr.OneTime, HasFile: rr.HasFile, Status: st, Views: rr.Views,
		FirstViewedAt: rr.FirstViewedAt, LastViewedAt: rr.LastViewedAt}
}

func (s *Server) receiptFromHeader(w http.ResponseWriter, r *http.Request) (string, *receiptRec, bool) {
	if !s.cfg.Receipts.Enabled {
		apiError(w, http.StatusNotFound, "not_found", "read receipts are disabled")
		return "", nil, false
	}
	tok := r.Header.Get("X-Receipt-Token")
	if tok == "" {
		apiError(w, http.StatusUnauthorized, "unauthorized", "missing X-Receipt-Token")
		return "", nil, false
	}
	id := receiptID(tok)
	rec, err := s.store.Get(r.Context(), store.KindReceipt, id)
	if s.storeFailure(w, r, err) {
		return "", nil, false
	}
	if err != nil {
		apiError(w, http.StatusNotFound, "not_found", "receipt not found or expired")
		return "", nil, false
	}
	rr, err := decodeRec[receiptRec](rec)
	if err != nil {
		apiError(w, http.StatusInternalServerError, "internal", "corrupt receipt")
		return "", nil, false
	}
	return id, rr, true
}

func (s *Server) getReceipt(w http.ResponseWriter, r *http.Request) {
	rid, rr, ok := s.receiptFromHeader(w, r)
	if !ok {
		return
	}
	s.emit(r, events.Event{Type: events.ReceiptViewed, SecretID: rr.SecretID})
	writeJSON(w, http.StatusOK, s.toReceiptResp("", rid, rr))
}

func (s *Server) revokeByReceipt(w http.ResponseWriter, r *http.Request) {
	id, rr, ok := s.receiptFromHeader(w, r)
	if !ok {
		return
	}
	s.revoke(w, r, id, rr)
}

func (s *Server) revoke(w http.ResponseWriter, r *http.Request, rid string, rr *receiptRec) {
	if _, err := s.deleteSecret(r, rr.SecretID, events.ReasonRevoked); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			apiError(w, http.StatusConflict, "conflict", "secret already viewed, revoked or expired")
			return
		}
		// A store outage: 503 with Retry-After (outcome_unknown when the
		// delete may have been applied), never a generic 500.
		s.storeFailure(w, r, err)
		return
	}
	s.updateReceipt(r.Context(), rid, func(rr *receiptRec) { rr.Status = statusRevoked })
	w.WriteHeader(http.StatusNoContent)
}

// ---- secret requests ----

type createRequestReq struct {
	PublicKey         string `json:"publicKey"`
	Label             string `json:"label"`
	Note              string `json:"note"`
	ExpiresIn         int64  `json:"expiresIn"`
	ResponseExpiresIn int64  `json:"responseExpiresIn"`
	Notify            bool   `json:"notify"`
}

// noteEnvelopeCap is the largest note envelope for max_note_length n:
// n Unicode code points of plaintext, encoded as raw UTF-8 (at most 4 bytes
// each) before encryption, plus envelope overhead.
func noteEnvelopeCap(n int) int { return 4*n + 512 }

// requestBodyLimit bounds a create-request body: the base64url fields at
// their caps (note, label, public key) plus JSON overhead (V3).
func (s *Server) requestBodyLimit() int64 {
	b64 := func(n int) int64 { return int64((n*4 + 2) / 3) }
	return b64(noteEnvelopeCap(s.cfg.Requests.MaxNoteLength)) + b64(noteEnvelopeCap(s.cfg.Requests.MaxLabelLength)) +
		b64(hushcrypto.RequestPublicKeySize) + 2048
}

func (s *Server) requestsEnabled(w http.ResponseWriter) bool {
	if !s.cfg.Requests.Enabled {
		apiError(w, http.StatusNotFound, "not_found", "secret requests are disabled")
		return false
	}
	return true
}

func (s *Server) createRequest(w http.ResponseWriter, r *http.Request) {
	if !s.requestsEnabled(w) {
		return
	}
	user, ok := s.creator(w, r)
	if !ok {
		return
	}
	var req createRequestReq
	if !decodeJSON(w, r, s.requestBodyLimit(), &req) {
		return
	}
	pk, err := hushcrypto.DecodeB64Strict(req.PublicKey)
	if err != nil || !validRequestPublicKey(pk) {
		apiError(w, http.StatusBadRequest, "bad_request", errRequestPublicKey)
		return
	}
	// The label is end-to-end encrypted by the requester (DESIGN §1.4); it is
	// stored and returned as an opaque envelope.
	var label []byte
	if req.Label != "" {
		label, err = hushcrypto.DecodeB64Strict(req.Label)
		// An empty plaintext seals to a valid (30-byte) envelope: links always carry a key.
		if err != nil || !validEnvelope(label, false) || len(label) > noteEnvelopeCap(s.cfg.Requests.MaxLabelLength) {
			apiError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("label must be an encrypted envelope of at most %d characters", s.cfg.Requests.MaxLabelLength))
			return
		}
	}
	// The note is encrypted with the same labelKey (DESIGN §4.7).
	var note []byte
	if req.Note != "" {
		n := s.cfg.Requests.MaxNoteLength
		if n == 0 {
			apiError(w, http.StatusBadRequest, "bad_request", "request notes are disabled")
			return
		}
		note, err = hushcrypto.DecodeB64Strict(req.Note)
		if err != nil || !validEnvelope(note, false) || len(note) > noteEnvelopeCap(n) {
			apiError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("note must be an encrypted envelope of at most %d characters", n))
			return
		}
	}
	if !s.validExpiry(req.ExpiresIn) || !s.validExpiry(req.ResponseExpiresIn) {
		if s.cfg.Policy.ForceExpiry.D() > 0 {
			s.expiryError(w)
			return
		}
		apiError(w, http.StatusBadRequest, "bad_request", "expiresIn/responseExpiresIn not allowed")
		return
	}
	var caller *auth.User
	if user.ID != "" {
		caller = &user
	}
	if req.Notify {
		if st, code, msg := s.checkNotify(caller); st != 0 {
			apiError(w, st, code, msg)
			return
		}
	}
	if !s.ownerQuota(w, r, store.KindRequest, user.ID) {
		return
	}
	createdBy := user.Email
	if user.Service {
		createdBy = user.ID
	}
	now := time.Now().UTC()
	tok := newToken()
	id := newID()
	rq := requestRec{Label: label, Note: note, PublicKey: pk, CreatedBy: s.sealCreator(string(store.KindRequest), id, createdBy),
		OwnerID: user.ID, CreatedAt: now,
		ExpiresAt: now.Add(time.Duration(req.ExpiresIn) * time.Second), ResponseTTL: req.ResponseExpiresIn,
		TokenHash: hashToken(tok), Status: reqOpen}
	if req.Notify {
		if rq.Notify, err = s.sealPII(string(store.KindRequest), id, notifyPII{Email: user.Email}); err != nil {
			slog.Error("seal request notification", "err", err)
			apiError(w, http.StatusInternalServerError, "internal", "could not create request")
			return
		}
	}
	if err := s.store.Create(r.Context(), store.Record{Kind: store.KindRequest, ID: id, Data: encodeRec(rq),
		ExpiresAt: rq.ExpiresAt, Owner: user.ID}); err != nil {
		s.storeFailure(w, r, err)
		return
	}
	s.emit(r, events.Event{Type: events.RequestCreated, Actor: createdBy, RequestID: id, Details: map[string]any{"expiresAt": rq.ExpiresAt}})
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "expiresAt": rq.ExpiresAt, "manageToken": tok})
}

func (s *Server) loadRequest(ctx context.Context, id string) (*requestRec, error) {
	rec, err := s.store.Get(ctx, store.KindRequest, id)
	if err != nil {
		return nil, err
	}
	if rec.ID != id { // defence in depth: the stored record must be the routed one
		return nil, store.ErrNotFound
	}
	rq, err := decodeRec[requestRec](rec)
	if err != nil {
		return nil, &corruptError{kind: store.KindRequest, id: id, err: err}
	}
	return rq, nil
}

func (rq *requestRec) effectiveStatus() string {
	if rq.Status == reqOpen && !time.Now().Before(rq.ExpiresAt) {
		return reqExpired
	}
	return rq.Status
}

func (s *Server) getRequest(w http.ResponseWriter, r *http.Request) {
	if !s.requestsEnabled(w) {
		return
	}
	id := r.PathValue("id")
	rq, err := s.loadRequest(r.Context(), id)
	if s.storeFailure(w, r, err) {
		return
	}
	if err != nil {
		apiError(w, http.StatusNotFound, "not_found", "request not found or expired")
		return
	}
	rq = s.settleFulfilling(r, id, rq)
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "label": b64u.EncodeToString(rq.Label), "note": b64u.EncodeToString(rq.Note),
		"publicKey": b64u.EncodeToString(rq.PublicKey), "keyVersion": rq.keyVersion(),
		"expiresAt": rq.ExpiresAt, "status": rq.effectiveStatus(), "requestedBy": strPtr(s.openCreator(string(store.KindRequest), id, rq.CreatedBy))})
}

type respondReq struct {
	Ciphertext         string `json:"ciphertext"`
	EphemeralPublicKey string `json:"ephemeralPublicKey"`
	HasFile            bool   `json:"hasFile"`
	FileSize           int64  `json:"fileSize"`
	// KeyVersion is the request key version the reply was encrypted to.
	KeyVersion *int `json:"keyVersion"`
}

var (
	errConflict   = errors.New("conflict")
	errKeyChanged = errors.New("request key changed")
)

func keyChanged(w http.ResponseWriter) {
	apiError(w, http.StatusPreconditionFailed, "key_changed", "the requester replaced their key; ask them for a new link")
}

func (s *Server) respondRequest(w http.ResponseWriter, r *http.Request) {
	if !s.requestsEnabled(w) || s.readOnly(w) {
		return
	}
	id := r.PathValue("id")
	var req respondReq
	if !decodeJSON(w, r, bodyLimit(s.cfg.Limits.MaxSecretBytes), &req) {
		return
	}
	if req.KeyVersion == nil || *req.KeyVersion < 1 {
		apiError(w, http.StatusBadRequest, "bad_request", "keyVersion is required")
		return
	}
	eph, err := hushcrypto.DecodeB64Strict(req.EphemeralPublicKey)
	if err != nil || !validResponseKeyMaterial(eph) {
		apiError(w, http.StatusBadRequest, "bad_request", errResponseKeyMaterial)
		return
	}
	rq, err := s.loadRequest(r.Context(), id)
	if s.storeFailure(w, r, err) {
		return
	}
	if err != nil {
		apiError(w, http.StatusNotFound, "not_found", "request not found or expired")
		return
	}
	if st := rq.effectiveStatus(); st != reqOpen {
		msg := "this request is no longer accepting responses"
		if st == reqFulfilling {
			msg = "this request was already answered; the reply's file is still being uploaded"
		}
		apiError(w, http.StatusConflict, "conflict", msg)
		return
	}
	if rq.keyVersion() != *req.KeyVersion {
		keyChanged(w)
		return
	}
	// Store the response secret first, then atomically attach it; if another
	// response wins the race, delete ours.
	// A reply gets the full max_secret_bytes even from a signed-out
	// responder: the requester invited them.
	resp, status, code, msg := s.newSecret(r, newSecretParams{
		ciphertext: req.Ciphertext, ttl: time.Duration(rq.ResponseTTL) * time.Second, oneTime: true,
		hasFile: req.HasFile, fileSize: req.FileSize, createdBy: "", requestID: id, maxBytes: s.cfg.Limits.MaxSecretBytes,
	})
	if status != 0 {
		apiError(w, status, code, msg)
		return
	}
	now := time.Now().UTC()
	responseExpiry := resp.ExpiresAt
	_, err = updateTyped(r.Context(), s.store, store.KindRequest, id, func(cur *requestRec, rec store.Record) (*requestRec, *time.Time, error) {
		if cur.effectiveStatus() != reqOpen {
			return nil, nil, errConflict
		}
		if cur.keyVersion() != *req.KeyVersion { // replaced since our check: same CAS as fulfilment
			return nil, nil, errKeyChanged
		}
		cur.ResponseSecretID, cur.EphemeralKey = resp.ID, eph
		if req.HasFile {
			// Fulfilling until the file arrives (the label and note stay:
			// the request reopens if it never does).
			cur.Status = reqFulfilling
		} else {
			cur.Status, cur.FulfilledAt = reqFulfilled, &now
			// Fulfilled: the encrypted label and note are no longer needed (Yopass clears them too).
			cur.Label, cur.Note = nil, nil
		}
		// Keep the request around as long as its response can be collected.
		exp := rec.ExpiresAt
		if responseExpiry.After(exp) {
			exp = responseExpiry
		}
		return cur, &exp, nil
	})
	if err != nil {
		if _, derr := s.store.Delete(context.WithoutCancel(r.Context()), store.KindSecret, resp.ID); derr != nil && !errors.Is(derr, store.ErrNotFound) {
			slog.ErrorContext(r.Context(), "respond: delete the orphaned response secret", "err", scrubID(derr, resp.ID)) // it still expires on its own
		} else {
			s.releaseBytes(r.Context(), resp.charged)
		}
		if errors.Is(err, errKeyChanged) {
			keyChanged(w)
			return
		}
		if errors.Is(err, errConflict) || errors.Is(err, store.ErrNotFound) {
			apiError(w, http.StatusConflict, "conflict", "this request is no longer accepting responses")
			return
		}
		s.storeFailure(w, r, err)
		return
	}
	if !req.HasFile {
		s.requestFulfilled(r, id, resp.ID, false)
	}
	writeJSON(w, http.StatusCreated, map[string]any{"secretId": resp.ID, "uploadToken": resp.UploadToken})
}

// settleFulfilling heals a request left "fulfilling" although its reply's
// file is ready (the fulfilment update after the upload failed even after
// retries): it is marked fulfilled now. It returns the current record.
func (s *Server) settleFulfilling(r *http.Request, id string, rq *requestRec) *requestRec {
	if rq.Status != reqFulfilling || rq.ResponseSecretID == "" {
		return rq
	}
	sr, _, err := s.loadSecret(r.Context(), rq.ResponseSecretID)
	if err != nil || (sr.FileState != fileReady && sr.FileState != fileClaimed) {
		return rq
	}
	s.requestFulfilled(r, id, rq.ResponseSecretID, true)
	if cur, err := s.loadRequest(r.Context(), id); err == nil {
		return cur
	}
	return rq
}

func (s *Server) requestWithToken(w http.ResponseWriter, r *http.Request) (string, *requestRec, bool) {
	if !s.requestsEnabled(w) {
		return "", nil, false
	}
	id := r.PathValue("id")
	rq, err := s.loadRequest(r.Context(), id)
	if s.storeFailure(w, r, err) {
		return "", nil, false
	}
	if err != nil || !tokenMatches(r.Header.Get("X-Request-Token"), rq.TokenHash) {
		apiError(w, http.StatusNotFound, "not_found", "request not found or invalid token")
		return "", nil, false
	}
	return id, rq, true
}

func (s *Server) getRequestResponse(w http.ResponseWriter, r *http.Request) {
	id, rq, ok := s.requestWithToken(w, r)
	if !ok {
		return
	}
	rq = s.settleFulfilling(r, id, rq)
	// While fulfilling, the reply is not collectable yet: no secret ID.
	out := map[string]any{"status": rq.effectiveStatus(), "secretId": nil, "ephemeralPublicKey": nil, "fulfilledAt": rq.FulfilledAt}
	if rq.Status == reqFulfilled {
		out["secretId"] = rq.ResponseSecretID
		out["ephemeralPublicKey"] = b64u.EncodeToString(rq.EphemeralKey)
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) cancelRequest(w http.ResponseWriter, r *http.Request) {
	id, _, ok := s.requestWithToken(w, r)
	if !ok {
		return
	}
	s.cancel(w, r, id)
}

func (s *Server) cancel(w http.ResponseWriter, r *http.Request, id string) {
	var respSecret string
	_, err := updateTyped(r.Context(), s.store, store.KindRequest, id, func(cur *requestRec, _ store.Record) (*requestRec, *time.Time, error) {
		if cur.Status == reqCancelled {
			return nil, nil, errConflict
		}
		respSecret = cur.ResponseSecretID
		cur.Status = reqCancelled
		return cur, nil, nil
	})
	if errors.Is(err, errConflict) {
		apiError(w, http.StatusConflict, "conflict", "request already cancelled")
		return
	}
	if s.storeFailure(w, r, err) {
		return
	}
	if err != nil {
		apiError(w, http.StatusNotFound, "not_found", "request not found")
		return
	}
	if respSecret != "" { // also destroy an uncollected response
		if _, derr := s.deleteSecret(r, respSecret, events.ReasonRevoked); derr != nil && !errors.Is(derr, store.ErrNotFound) {
			slog.Error("cancel request: delete the uncollected response", "err", derr) // it still expires on its own
		}
	}
	s.emit(r, events.Event{Type: events.RequestCancelled, RequestID: id})
	w.WriteHeader(http.StatusNoContent)
}

// ---- dashboard ----

// requireUser returns the signed-in user's owner ID.
func (s *Server) requireUser(w http.ResponseWriter, r *http.Request) (string, bool) {
	u := s.auth.User(r)
	if u == nil {
		apiError(w, http.StatusUnauthorized, "unauthorized", "sign in required")
		return "", false
	}
	return u.ID, true
}

// maxListItems caps dashboard lists (L7): newest first, with
// "truncated": true when more exist.
const maxListItems = 500

func capList(recs []store.Record) ([]store.Record, bool) {
	if len(recs) > maxListItems {
		return recs[:maxListItems], true
	}
	return recs, false
}

func (s *Server) mySecrets(w http.ResponseWriter, r *http.Request) {
	email, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	recs, err := s.store.ListByOwner(r.Context(), store.KindReceipt, email)
	if s.storeFailure(w, r, err) {
		return
	}
	recs, truncated := capList(recs)
	items := make([]receiptResp, 0, len(recs))
	for _, rec := range recs {
		if rr, err := decodeRec[receiptRec](rec); err == nil {
			items = append(items, s.toReceiptResp(rec.ID, rec.ID, rr))
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "truncated": truncated})
}

func (s *Server) myRevokeSecret(w http.ResponseWriter, r *http.Request) {
	email, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	secretID := r.PathValue("id")
	sr, _, err := s.loadSecret(r.Context(), secretID)
	if s.storeFailure(w, r, err) {
		return
	}
	if err != nil || sr.OwnerID != email || sr.ReceiptID == "" {
		apiError(w, http.StatusNotFound, "not_found", "secret not found")
		return
	}
	rec, err := s.store.Get(r.Context(), store.KindReceipt, sr.ReceiptID)
	if s.storeFailure(w, r, err) {
		return
	}
	if err != nil {
		apiError(w, http.StatusNotFound, "not_found", "secret not found")
		return
	}
	rr, err := decodeRec[receiptRec](rec)
	if err != nil {
		slog.Error("corrupt receipt record", "receipt", events.Fingerprint(sr.ReceiptID), "err", err)
		apiError(w, http.StatusInternalServerError, "internal", "could not revoke secret")
		return
	}
	s.revoke(w, r, sr.ReceiptID, rr)
}

func (s *Server) myRequests(w http.ResponseWriter, r *http.Request) {
	email, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	recs, err := s.store.ListByOwner(r.Context(), store.KindRequest, email)
	if s.storeFailure(w, r, err) {
		return
	}
	recs, truncated := capList(recs)
	items := make([]map[string]any, 0, len(recs))
	for _, rec := range recs {
		rq, err := decodeRec[requestRec](rec)
		if err != nil {
			continue
		}
		items = append(items, map[string]any{"id": rec.ID, "label": b64u.EncodeToString(rq.Label), "note": b64u.EncodeToString(rq.Note), "status": rq.effectiveStatus(),
			"createdAt": rq.CreatedAt, "expiresAt": rq.ExpiresAt, "fulfilledAt": rq.FulfilledAt})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "truncated": truncated})
}

func (s *Server) myCancelRequest(w http.ResponseWriter, r *http.Request) {
	email, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	rq, err := s.loadRequest(r.Context(), id)
	if s.storeFailure(w, r, err) {
		return
	}
	if err != nil || rq.OwnerID != email {
		apiError(w, http.StatusNotFound, "not_found", "request not found")
		return
	}
	s.cancel(w, r, id)
}
