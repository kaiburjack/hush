package server

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/HBTGmbH/hush/internal/auth"
	"github.com/HBTGmbH/hush/internal/blob"
	"github.com/HBTGmbH/hush/internal/events"
	"github.com/HBTGmbH/hush/internal/hushcrypto"
	"github.com/HBTGmbH/hush/internal/store"
)

// ---- config & identity ----

type configResp struct {
	AppName  string         `json:"appName"`
	LogoURL  *string        `json:"logoUrl"`
	Theme    map[string]any `json:"theme"`
	Footer   *string        `json:"footer"`
	Auth     map[string]any `json:"auth"`
	Limits   map[string]any `json:"limits"`
	Features map[string]any `json:"features"`
	User     *auth.User     `json:"user"`
	LinksURL *string        `json:"linksUrl"`
	// APIURL is public_url: the origin of this API (a separately hosted UI
	// learns it from its own runtime config; this confirms it).
	APIURL   *string        `json:"apiUrl"`
	Policy   map[string]any `json:"policy"`
	UI       map[string]any `json:"ui"`
	Timeouts map[string]any `json:"timeouts"`
	// Build identifies the UI bundle this server embeds (X-Hush-Build).
	Build string `json:"build"`
}

func strPtr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// getConfig answers /api/config. Signed-out callers all get the same
// document (no per-request content: nothing in it depends on headers such
// as Accept-Language, so it needs no Vary), encoded once.
func (s *Server) getConfig(w http.ResponseWriter, r *http.Request) {
	caller := s.auth.Caller(r)
	if caller == nil {
		w.Header()["Content-Type"] = ctJSONVal
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(s.anonConfigJSON()) // a failed write means the client is gone
		return
	}
	writeJSON(w, http.StatusOK, s.configDoc(caller, s.auth.User(r)))
}

// anonConfigJSON is /api/config for signed-out callers, encoded once (with
// json's HTML escaping: prerendered pages embed it in a <script> element).
func (s *Server) anonConfigJSON() []byte {
	s.anonConfigOnce.Do(func() { s.anonConfig = configJSON(s.configDoc(nil, nil)) })
	return s.anonConfig
}

func configJSON(doc configResp) []byte {
	var b bytes.Buffer
	if err := json.NewEncoder(&b).Encode(doc); err != nil {
		panic(err) // only maps, strings and numbers: cannot fail
	}
	return b.Bytes()
}

// maxSecretBytes is the envelope limit for a new secret or a request reply
// by caller (nil: signed out): the sender of the bytes is what counts.
func (s *Server) maxSecretBytes(caller *auth.User) int64 {
	if caller == nil {
		return s.cfg.Limits.MaxSecretBytesAnonymous
	}
	return s.cfg.Limits.MaxSecretBytes
}

// configDoc builds /api/config for caller (session user or API token; nil
// when signed out) and the session user.
func (s *Server) configDoc(caller, user *auth.User) configResp {
	c := s.cfg
	exp := make([]int64, len(c.Limits.Expiries))
	for i, e := range c.Limits.Expiries {
		exp[i] = int64(e.D().Seconds())
	}
	var forced *int64
	if f := c.Policy.ForceExpiry.D(); f > 0 {
		v := int64(f.Seconds())
		forced = &v
	}
	var customCSS *string
	if c.Theme.CustomCSS != "" && c.Theme.AssetsDir != "" {
		customCSS = strPtr(s.apiURL(s.brandingURL("/branding/" + strings.TrimPrefix(c.Theme.CustomCSS, "/"))))
	}
	return configResp{
		AppName: c.Theme.AppName,
		LogoURL: strPtr(s.apiURL(s.brandingURL(c.Theme.LogoURL))),
		Theme: map[string]any{"primary": c.Theme.PrimaryColor, "accent": c.Theme.AccentColor, "mode": c.Theme.Mode, "customCss": customCSS,
			"faviconUrl": strPtr(s.apiURL(s.brandingURL(c.Theme.FaviconURL)))},
		Footer: strPtr(c.Theme.Footer),
		// Absolute (on public_url) when UIs on other origins read them.
		Auth: map[string]any{"enabled": c.Auth.Enabled, "loginUrl": s.apiURL("/auth/login"), "logoutUrl": s.apiURL("/auth/logout"),
			"requireForCreate": c.Auth.Enabled && (c.Auth.RequireForCreate || c.Auth.RequireForAll),
			"requireForAll":    c.Auth.Enabled && c.Auth.RequireForAll, "logoutRedirect": c.Auth.Enabled && c.Auth.LogoutRedirect},
		// maxSecretBytes: for this caller's new secrets and request replies;
		// maxSecretBytesSignedIn: what signing in allows.
		Limits: map[string]any{"maxSecretBytes": s.maxSecretBytes(caller), "maxSecretBytesSignedIn": c.Limits.MaxSecretBytes,
			"maxFileBytes": c.Limits.MaxFileBytes,
			"expiries":     exp, "defaultExpiry": int64(c.Limits.DefaultExpiry.D().Seconds()),
			"maxExpiry": int64(c.Limits.MaxExpiry.D().Seconds()), "allowCustomExpiry": c.Limits.AllowCustomExpiry},
		Features: map[string]any{"files": c.Files.Enabled && s.blobs != nil, "requests": c.Requests.Enabled,
			"receipts": c.Receipts.Enabled, "readOnly": c.ReadOnly,
			"restrictedRecipients": c.RestrictedRecipients.Enabled, "emailCodes": c.RestrictedRecipients.EmailCodes,
			"notifications": c.SMTP.Enabled(), "maxNoteLength": c.Requests.MaxNoteLength, "maxLabelLength": c.Requests.MaxLabelLength},
		User:     user,
		LinksURL: s.linksURL(),
		APIURL:   strPtr(strings.TrimRight(c.PublicURL, "/")),
		Policy: map[string]any{"minExpiry": int64(c.Policy.MinExpiry.D().Seconds()), "forceExpiry": forced,
			"defaultOneTime": c.Policy.DefaultOneTime || c.Policy.ForceOneTime, "forceOneTime": c.Policy.ForceOneTime,
			"forceGeneratedKey": c.Policy.ForceGeneratedKey, "defaultReadReceipt": c.Policy.DefaultReadReceipt,
			"disableOneClickLink": c.Policy.DisableOneClickLink, "prefetchSecret": c.Policy.PrefetchSecret},
		// Clients derive their watchdogs from these (they must wait longer).
		Timeouts: map[string]any{"apiMs": (c.HTTP.APIReadTimeout.D() + c.HTTP.APIWriteTimeout.D()).Milliseconds(),
			"transferIdleMs": c.HTTP.TransferIdleTimeout.D().Milliseconds()},
		UI: map[string]any{"helpPage": c.UI.HelpPage, "themeSwitcher": c.UI.ThemeSwitcher, "languageSwitcher": c.UI.LanguageSwitcher,
			"hideAppName": c.UI.HideAppName, "passwordGenerator": c.UI.PasswordGenerator, "privacyNoticeUrl": strPtr(c.UI.PrivacyNoticeURL), "imprintUrl": strPtr(c.UI.ImprintURL)},
		Build: s.buildID,
	}
}

// linksURL is the base for share links: links_url, else frontend_url (the
// separately hosted UI opens them), else public_url, else nil (the browser
// uses its own origin).
func (s *Server) linksURL() *string {
	for _, u := range []string{s.cfg.LinksURL, s.cfg.FrontendURL} {
		if u != "" {
			return strPtr(strings.TrimRight(u, "/"))
		}
	}
	return strPtr(strings.TrimRight(s.cfg.PublicURL, "/"))
}

func (s *Server) getMe(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"user": s.auth.User(r)})
}

// creator returns the signed-in user (zero value if anonymous) and whether
// the request may create content. It writes the error response when it may not.
func (s *Server) creator(w http.ResponseWriter, r *http.Request) (auth.User, bool) {
	if s.readOnly(w) {
		return auth.User{}, false
	}
	u := s.auth.Caller(r) // session user or API token
	if u == nil && s.cfg.Auth.Enabled && (s.cfg.Auth.RequireForCreate || s.cfg.Auth.RequireForAll) {
		s.emit(r, events.Event{Type: events.AccessDenied, Details: map[string]any{"reason": "login_required", "path": r.URL.Path}})
		apiError(w, http.StatusUnauthorized, "unauthorized", "sign in to create secrets")
		return auth.User{}, false
	}
	if u == nil {
		return auth.User{}, true
	}
	return *u, true
}

// ---- create ----

type createSecretReq struct {
	Ciphertext  string `json:"ciphertext"`
	ExpiresIn   int64  `json:"expiresIn"`
	OneTime     bool   `json:"oneTime"`
	Protected   bool   `json:"passwordProtected"` // has a password; the server never sees it
	HasFile     bool   `json:"hasFile"`
	FileSize    int64  `json:"fileSize"`
	Receipt     *bool  `json:"receipt"`
	RequireAuth bool   `json:"requireAuth"`
	Recipient   string `json:"recipient"`
	Notify      bool   `json:"notify"`
	NotifyLabel string `json:"notifyLabel"`
}

type createSecretResp struct {
	ID           string    `json:"id"`
	ExpiresAt    time.Time `json:"expiresAt"`
	ReceiptToken *string   `json:"receiptToken"`
	UploadToken  *string   `json:"uploadToken"`
	Restricted   bool      `json:"restricted"`
	// res: the bytes reserved against the byte quotas (text and declared
	// file size), refunded when the create fails after all.
	res *reservation
}

// expiryError explains why an expiry was refused.
func (s *Server) expiryError(w http.ResponseWriter) {
	if s.cfg.Policy.ForceExpiry.D() > 0 {
		apiError(w, http.StatusBadRequest, "bad_request", "Expiration does not match server policy")
		return
	}
	apiError(w, http.StatusBadRequest, "bad_request", "expiresIn is not an allowed expiry")
}

// bodyLimit bounds a create/reply body carrying an envelope of at most
// maxBytes (base64 plus the other fields).
func bodyLimit(maxBytes int64) int64 { return maxBytes*4/3 + 8192 }

func (s *Server) createSecret(w http.ResponseWriter, r *http.Request) {
	user, ok := s.creator(w, r)
	if !ok {
		return
	}
	var caller *auth.User
	if user.ID != "" {
		caller = &user
	}
	maxBytes := s.maxSecretBytes(caller) // signed out: the smaller anonymous limit
	var req createSecretReq
	if !decodeJSON(w, r, bodyLimit(maxBytes), &req) {
		return
	}
	if !s.validExpiry(req.ExpiresIn) {
		s.expiryError(w)
		return
	}
	x, st, code, msg := s.checkCreateExtras(caller, req)
	if st != 0 {
		apiError(w, st, code, msg)
		return
	}
	if !s.ownerQuota(w, r, store.KindSecret, user.ID) {
		return
	}
	wantReceipt := s.cfg.Policy.DefaultReadReceipt
	if req.Receipt != nil {
		wantReceipt = *req.Receipt
	}
	createdBy := user.Email
	if user.Service {
		createdBy = user.ID // "service:<name>"
	}
	resp, status, code, msg := s.newSecret(r, newSecretParams{
		ciphertext: req.Ciphertext, ttl: time.Duration(req.ExpiresIn) * time.Second, oneTime: req.OneTime,
		protected: req.Protected, hasFile: req.HasFile, fileSize: req.FileSize, createdBy: createdBy, ownerID: user.ID,
		receipt: wantReceipt || x.Notify, track: true, extras: x, senderEmail: user.Email, maxBytes: maxBytes,
	})
	if status != 0 {
		apiError(w, status, code, msg)
		return
	}
	writeJSON(w, http.StatusCreated, resp)
}

type newSecretParams struct {
	ciphertext string
	ttl        time.Duration
	oneTime    bool
	protected  bool // has a password (the server never sees it)
	hasFile    bool
	fileSize   int64
	createdBy  string
	ownerID    string
	receipt    bool   // return a read-receipt token
	track      bool   // keep a receipt record for a signed-in owner's dashboard
	requestID  string // set for request responses
	extras     createExtras
	// senderEmail is stored (encrypted) for restricted secrets.
	senderEmail string
	// maxBytes caps the envelope (limits.max_secret_bytes, or
	// max_secret_bytes_anonymous for a signed-out creator).
	maxBytes int64
}

// newSecret validates and stores a secret. On failure it returns a non-zero
// HTTP status with an error code and message.
func (s *Server) newSecret(r *http.Request, p newSecretParams) (*createSecretResp, int, string, string) {
	ct, err := hushcrypto.DecodeB64Strict(p.ciphertext)
	if err != nil || !validEnvelope(ct, p.protected) {
		return nil, http.StatusBadRequest, "bad_request", "ciphertext is not a valid envelope"
	}
	if int64(len(ct)) > p.maxBytes {
		msg := "secret too large (max " + strconv.FormatInt(p.maxBytes, 10) + " bytes)"
		if p.maxBytes < s.cfg.Limits.MaxSecretBytes && s.cfg.Auth.Enabled {
			msg += "; sign in to send up to " + strconv.FormatInt(s.cfg.Limits.MaxSecretBytes, 10) + " bytes"
		}
		return nil, http.StatusRequestEntityTooLarge, "too_large", msg
	}
	if p.hasFile {
		if s.blobs == nil {
			return nil, http.StatusBadRequest, "bad_request", "file uploads are disabled"
		}
		if p.fileSize < 16 {
			return nil, http.StatusBadRequest, "bad_request", "fileSize is invalid"
		}
		if p.fileSize > s.maxEncryptedFile() {
			return nil, http.StatusRequestEntityTooLarge, "too_large", "file too large (max " + strconv.FormatInt(s.cfg.Limits.MaxFileBytes, 10) + " bytes)"
		}
	} else if p.fileSize != 0 {
		return nil, http.StatusBadRequest, "bad_request", "fileSize requires hasFile"
	}

	// The text and the declared file size count against the byte quotas.
	textBytes, fileBytes := int64(len(ct)), int64(0)
	if p.hasFile {
		fileBytes = p.fileSize
	}
	res, st, code, msg := s.reserveBytes(r, p.ownerID, textBytes, fileBytes)
	if st != 0 {
		return nil, st, code, msg
	}
	now := time.Now().UTC()
	expiresAt := now.Add(p.ttl)
	recExpiry := expiresAt
	rec := secretRec{Ciphertext: ct, OneTime: p.oneTime, Password: p.protected, CreatedAt: now,
		OwnerID: p.ownerID, RequestID: p.requestID, RequireAuth: p.extras.RequireAuth}
	if w := s.cfg.Limits.UploadWindow.D(); p.hasFile && w > 0 && now.Add(w).Before(expiresAt) {
		// The file must arrive within limits.upload_window, or the sweeper
		// removes the secret and releases its reservation (a reply's
		// request reopens).
		recExpiry, rec.FullExpiry = now.Add(w), expiresAt
	}
	if p.extras.Recipient != "" {
		// Recipient and sender addresses live only in the sealed PII.
		rec.Restricted = true
	}
	resp := &createSecretResp{ExpiresAt: expiresAt, Restricted: rec.Restricted, res: res}
	if p.hasFile {
		up := newToken()
		rec.HasFile, rec.FileSize, rec.FileState, rec.UploadHash = true, p.fileSize, filePending, hashToken(up)
		resp.UploadToken = &up
	}
	// Receipts: returned to the creator when the feature is on; tracked for
	// signed-in users regardless so their dashboard works.
	var rtoken string
	wantToken := p.receipt && s.cfg.Receipts.Enabled
	if wantToken || (p.track && p.ownerID != "") {
		rtoken = newToken()
		rec.ReceiptID = receiptID(rtoken)
		if wantToken {
			resp.ReceiptToken = &rtoken
		}
	}

	ctx := r.Context()
	// release refunds the reservation after a failure: on every path
	// except an unknown outcome, where the record may exist (the hourly
	// re-derivation reconciles the total; the hourly quotas keep the charge).
	release := func(err error) {
		if !errors.Is(err, store.ErrOutcomeUnknown) {
			s.refund(ctx, res)
		}
	}
	for range 3 {
		resp.ID = newID()
		if rec.Restricted {
			if rec.PII, err = s.sealPII(string(store.KindSecret), resp.ID, secretPII{Recipient: p.extras.Recipient, Sender: p.senderEmail}); err != nil {
				slog.ErrorContext(ctx, "seal recipient", "err", err)
				release(err)
				return nil, http.StatusInternalServerError, "internal", "could not store secret"
			}
		}
		err = s.store.Create(ctx, store.Record{Kind: store.KindSecret, ID: resp.ID, Data: encodeRec(rec), ExpiresAt: recExpiry})
		if !errors.Is(err, store.ErrExists) {
			break
		}
	}
	if err != nil {
		release(err)
		st, code, msg := s.createFailure(r, "create secret", err)
		return nil, st, code, msg
	}
	if rec.ReceiptID != "" {
		var by []byte
		if !rec.Restricted {
			by = s.sealCreator(string(store.KindReceipt), rec.ReceiptID, p.createdBy)
		}
		rr := receiptRec{SecretID: resp.ID, CreatedBy: by, OwnerID: p.ownerID, CreatedAt: now, SecretExpiresAt: expiresAt,
			OneTime: p.oneTime, HasFile: p.hasFile, Status: statusPending, Restricted: rec.Restricted}
		var err error
		if p.extras.Notify {
			rr.Notify, err = s.sealPII(string(store.KindReceipt), rec.ReceiptID, notifyPII{Email: p.senderEmail, Label: p.extras.NotifyLabel})
		}
		if err == nil {
			err = s.store.Create(ctx, store.Record{Kind: store.KindReceipt, ID: rec.ReceiptID, Data: encodeRec(rr),
				ExpiresAt: expiresAt.Add(s.cfg.Receipts.Retention.D()), Owner: p.ownerID})
		}
		if err != nil {
			// Without its receipt the secret would be untracked (no
			// dashboard entry, no notification, a dead receipt token):
			// remove it and let the client retry.
			if _, derr := s.store.Delete(context.WithoutCancel(ctx), store.KindSecret, resp.ID); derr != nil && !errors.Is(derr, store.ErrNotFound) {
				slog.ErrorContext(ctx, "create receipt: delete the secret", "secret", events.Fingerprint(resp.ID), "err", scrubID(derr, resp.ID))
			} else {
				s.refund(ctx, res)
			}
			if errors.Is(err, store.ErrOutcomeUnknown) { // the receipt may exist, but its secret is gone
				err = fmt.Errorf("%s", err.Error())
			}
			st, code, msg := s.createFailure(r, "create receipt", err)
			return nil, st, code, msg
		}
	}
	details := map[string]any{"oneTime": p.oneTime, "hasFile": p.hasFile, "passwordProtected": p.protected,
		"expiresAt": expiresAt, "fileSize": p.fileSize}
	if rec.Restricted {
		details["restricted"] = true
	}
	if rec.RequireAuth {
		details["requireAuth"] = true
	}
	s.emit(r, events.Event{Type: events.SecretCreated, Actor: p.createdBy, SecretID: resp.ID, RequestID: p.requestID, Details: details})
	return resp, 0, "", ""
}

// createFailure logs a failed create and returns its error response
// (status, code, message).
func (s *Server) createFailure(r *http.Request, what string, err error) (int, string, string) {
	switch {
	case s.clientGone(r, err):
	case errors.Is(err, store.ErrStorageFull):
		slog.ErrorContext(r.Context(), what, "err", err)
		return http.StatusInsufficientStorage, "storage_full", "storage is full; try again later"
	case errors.Is(err, store.ErrOutcomeUnknown):
		slog.ErrorContext(r.Context(), what, "err", err)
		return http.StatusServiceUnavailable, "outcome_unknown", "the storage backend failed mid-request; the secret may or may not have been stored"
	default:
		s.logStoreUnavailable(r.Context(), fmt.Errorf("%s: %w", what, err))
	}
	return http.StatusServiceUnavailable, "unavailable", "storage is temporarily unavailable; try again shortly"
}

// ---- status & open ----

type secretStatusResp struct {
	ID                string    `json:"id"`
	OneTime           bool      `json:"oneTime"`
	HasFile           bool      `json:"hasFile"`
	FileSize          int64     `json:"fileSize"`
	PasswordProtected bool      `json:"passwordProtected"`
	ExpiresAt         time.Time `json:"expiresAt"`
	Ready             bool      `json:"ready"`
	RequireAuth       bool      `json:"requireAuth"`
	Restricted        bool      `json:"restricted"`
}

func (s *Server) loadSecret(ctx context.Context, id string) (*secretRec, store.Record, error) {
	rec, err := s.store.Get(ctx, store.KindSecret, id)
	if err != nil {
		return nil, rec, err
	}
	if rec.ID != id {
		return nil, rec, store.ErrNotFound
	}
	sr, err := decodeRec[secretRec](rec)
	if err != nil {
		return nil, rec, &corruptError{kind: store.KindSecret, id: id, err: err}
	}
	return sr, rec, nil
}

func (s *Server) secretStatus(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !s.cfg.Policy.PrefetchSecret {
		// policy.prefetch_secret: false: nobody can probe whether an ID
		// exists or is one-time without opening it.
		apiError(w, http.StatusNotFound, "not_found", "secret not found — it may have expired or already been viewed")
		return
	}
	sr, rec, err := s.loadSecret(r.Context(), id)
	if s.storeFailure(w, r, err) {
		return
	}
	if err != nil || sr.FileState == fileClaimed {
		apiError(w, http.StatusNotFound, "not_found", "secret not found — it may have expired or already been viewed")
		return
	}
	// API tokens can never open restricted or sign-in-only secrets, so they
	// don't get to read their metadata either.
	if c := s.auth.Caller(r); c != nil && c.Service && (sr.RequireAuth || sr.Restricted) {
		s.denyOpen(w, r, id, errAuthRequired)
		return
	}
	writeJSON(w, http.StatusOK, secretStatusResp{ID: id, OneTime: sr.OneTime, HasFile: sr.HasFile, FileSize: sr.FileSize,
		PasswordProtected: sr.Password, ExpiresAt: finalExpiry(sr, rec), Ready: !sr.HasFile || sr.FileState == fileReady,
		RequireAuth: sr.RequireAuth, Restricted: sr.Restricted})
}

type openResp struct {
	Ciphertext        string  `json:"ciphertext"`
	OneTime           bool    `json:"oneTime"`
	HasFile           bool    `json:"hasFile"`
	FileSize          int64   `json:"fileSize"`
	PasswordProtected bool    `json:"passwordProtected"`
	DownloadURL       *string `json:"downloadUrl"`
	DownloadToken     *string `json:"downloadToken"`
}

var errNotReady = errors.New("not ready")

func (s *Server) openSecret(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	caller := s.auth.Caller(r)
	grantEmail := s.auth.Grant(r, id)
	var opened secretRec
	var token string
	var acc access
	burned := false
	_, err := updateTyped(r.Context(), s.store, store.KindSecret, id, func(cur *secretRec, _ store.Record) (*secretRec, *time.Time, error) {
		opened, burned, token, acc = *cur, false, "", access{}
		if cur.HasFile && cur.FileState == fileClaimed {
			return nil, nil, store.ErrNotFound
		}
		// Authorise before anything is consumed: a refusal never burns.
		a, aerr := s.authorizeOpen(cur, id, caller, grantEmail)
		if aerr != nil {
			return nil, nil, aerr
		}
		acc = a
		if cur.HasFile && cur.FileState != fileReady {
			return nil, nil, errNotReady
		}
		if a.pin != "" && cur.RecipientSub == "" {
			cur.RecipientSub = s.pinFor(id, a.pin) // the first recipient account to open it owns it
		}
		switch {
		case cur.OneTime && !cur.HasFile:
			burned = true
			return nil, nil, nil // delete: burn after reading
		case cur.OneTime && cur.HasFile:
			token = newToken()
			cur.FileState, cur.ClaimHash = fileClaimed, hashToken(token)
		default:
			cur.Views++
			if cur.HasFile {
				if cur.DownloadToken == "" {
					cur.DownloadToken = newToken()
				}
				token = cur.DownloadToken
			}
		}
		return cur, nil, nil
	})
	if s.denyOpen(w, r, id, err) {
		return
	}
	switch {
	case errors.Is(err, store.ErrNotFound):
		apiError(w, http.StatusNotFound, "not_found", "secret not found — it may have expired or already been viewed")
		return
	case errors.Is(err, errNotReady):
		apiError(w, http.StatusConflict, "not_ready", "the file for this secret is still being uploaded")
		return
	case errors.Is(err, store.ErrOutcomeUnknown):
		// The consume may have been applied: never retry it here.
		slog.Error("open secret: outcome unknown", "secret", events.Fingerprint(id), "err", scrubID(err, id))
		apiError(w, http.StatusServiceUnavailable, "outcome_unknown",
			"the secret may have been opened; if the link no longer works, ask the sender for a new one")
		return
	case s.storeFailure(w, r, err):
		return
	}

	if burned {
		s.releaseSecret(r.Context(), &opened)
	}
	resp := openResp{Ciphertext: b64u.EncodeToString(opened.Ciphertext), OneTime: opened.OneTime, HasFile: opened.HasFile,
		FileSize: opened.FileSize, PasswordProtected: opened.Password}
	if opened.HasFile {
		u := "/api/secrets/" + id + "/file"
		resp.DownloadURL, resp.DownloadToken = &u, &token
	}
	s.markViewed(r, id, &opened, burned, acc)
	writeJSON(w, http.StatusOK, resp)
}

// markViewed updates the receipt, sends the first-view notification and
// emits view/burn events.
func (s *Server) markViewed(r *http.Request, id string, sr *secretRec, burned bool, acc access) {
	details := map[string]any{"oneTime": sr.OneTime, "hasFile": sr.HasFile}
	ev := events.Event{Type: events.SecretViewed, SecretID: id, RequestID: sr.RequestID, Details: details}
	if sr.Restricted {
		details["restricted"], details["userEmail"], details["accessMethod"] = true, acc.email, acc.method
		ev.Actor = acc.email
	}
	s.emit(r, ev)
	now := time.Now().UTC()
	var notify []byte
	var final receiptRec
	s.updateReceipt(r.Context(), sr.ReceiptID, func(rr *receiptRec) {
		// Reset on every run: the update is re-run after a conflict, and a
		// run that took the address but lost the race must not mail.
		notify = nil
		first := rr.FirstViewedAt == nil
		rr.Views++
		if first {
			rr.FirstViewedAt = &now
			if sr.Restricted && rr.Viewer == nil {
				if v, err := s.sealPII(string(store.KindReceipt), sr.ReceiptID, viewerPII{Email: acc.email}); err == nil {
					rr.Viewer, rr.AccessMethod = v, acc.method
				}
			}
			// One mail, on the first view only; the address is removed now
			// whether or not the mail can be sent.
			notify, rr.Notify = rr.Notify, nil
		}
		rr.LastViewedAt = &now
		if burned {
			rr.Status = statusBurned
		} else if rr.Status == statusPending {
			rr.Status = statusViewed
		}
		final = *rr
	})
	if notify != nil && !(acc.userID != "" && acc.userID == sr.OwnerID) { // no mail for the sender's own view
		var n notifyPII
		if err := s.openPII(string(store.KindReceipt), sr.ReceiptID, notify, &n); err != nil {
			slog.Error("notification address unreadable (session_key changed?)", "err", err)
		} else {
			s.notifySecretViewed(r.Context(), id, &final, n, now)
		}
	}
	if burned {
		// Same actor as secret.viewed (the code-verified recipient of a
		// restricted secret), so the two lines correlate.
		s.emit(r, events.Event{Type: events.SecretDeleted, Actor: ev.Actor, SecretID: id, RequestID: sr.RequestID,
			Details: map[string]any{"reason": events.ReasonBurned}})
	}
}

// detachedRetries are the pauses between attempts of cleanup that must not
// be lost to a store blip (the default of Server.detachedRetries).
var detachedRetries = [...]time.Duration{50 * time.Millisecond, 250 * time.Millisecond, time.Second}

// retryDetached runs op (with a context detached from the request) until
// it succeeds, reports done (ErrNotFound, errSkip) or fails with an unknown
// outcome, which is never retried: op may not be idempotent.
func (s *Server) retryDetached(ctx context.Context, op func(context.Context) error) error {
	ctx = context.WithoutCancel(ctx)
	var err error
	for i := 0; ; i++ {
		err = op(ctx)
		if err == nil || errors.Is(err, store.ErrNotFound) || errors.Is(err, errSkip) || errors.Is(err, store.ErrOutcomeUnknown) {
			return err
		}
		var ce *corruptError
		if i >= len(s.detachedRetries) || errors.As(err, &ce) {
			return err
		}
		time.Sleep(s.detachedRetries[i])
	}
}

// updateReceipt applies fn to a receipt, retrying store failures: a lost
// update would show a burned secret as pending.
func (s *Server) updateReceipt(ctx context.Context, rid string, fn func(*receiptRec)) {
	if rid == "" {
		return
	}
	err := s.retryDetached(ctx, func(ctx context.Context) error {
		_, err := updateTyped(ctx, s.store, store.KindReceipt, rid, func(rr *receiptRec, _ store.Record) (*receiptRec, *time.Time, error) {
			fn(rr)
			return rr, nil, nil
		})
		return err
	})
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		slog.ErrorContext(ctx, "update receipt", "receipt", events.Fingerprint(rid), "err", err)
	}
}

// ---- files ----

var (
	errUploadInProgress = errors.New("upload in progress")
	errAlreadyUploaded  = errors.New("file already uploaded")
	errUploadSuperseded = errors.New("upload superseded by a newer attempt")
)

// supersedeWait bounds how long a retried upload waits for the attempt it
// replaces to end (var for tests).
var supersedeWait = 10 * time.Second

// uploadAttempt is a file upload in progress on this instance.
type uploadAttempt struct {
	stopped atomic.Bool
	rc      *http.ResponseController
	done    chan struct{} // closed when the attempt's handler is finished
}

// stop ends the attempt: its body reads fail from now on, and a read
// blocked on a stalled connection returns at once.
func (a *uploadAttempt) stop() {
	a.stopped.Store(true)
	_ = a.rc.SetReadDeadline(time.Now()) // best effort: the stopped flag fails the next read anyway
}

// stoppableBody fails reads once its attempt was stopped.
type stoppableBody struct {
	io.ReadCloser
	a *uploadAttempt
}

func (b stoppableBody) Read(p []byte) (int, error) {
	if b.a.stopped.Load() {
		return 0, errUploadSuperseded
	}
	return b.ReadCloser.Read(p)
}

// claimUpload registers an upload of id on this instance. An earlier
// attempt still running here (the uploader aborted it, but its connection
// has not closed yet or is held open by a proxy) is stopped first, and
// claimUpload waits until it has reverted the secret to pending. It
// returns false when that attempt does not end in time.
func (s *Server) claimUpload(ctx context.Context, w http.ResponseWriter, id string) (*uploadAttempt, bool) {
	a := &uploadAttempt{rc: http.NewResponseController(w), done: make(chan struct{})}
	timeout := time.NewTimer(supersedeWait)
	defer timeout.Stop()
	for {
		s.uploadsMu.Lock()
		prev := s.uploads[id]
		if prev == nil {
			if s.uploads == nil {
				s.uploads = map[string]*uploadAttempt{}
			}
			s.uploads[id] = a
			s.uploadsMu.Unlock()
			return a, true
		}
		s.uploadsMu.Unlock()
		prev.stop()
		select {
		case <-prev.done:
		case <-timeout.C:
			return nil, false
		case <-ctx.Done():
			return nil, false
		}
	}
}

// releaseUpload unregisters a finished attempt.
func (s *Server) releaseUpload(id string, a *uploadAttempt) {
	s.uploadsMu.Lock()
	if s.uploads[id] == a {
		delete(s.uploads, id)
	}
	s.uploadsMu.Unlock()
	close(a.done)
}

func (s *Server) uploadFile(w http.ResponseWriter, r *http.Request) {
	if s.blobs == nil {
		apiError(w, http.StatusNotFound, "not_found", "file uploads are disabled")
		return
	}
	if s.readOnly(w) {
		return
	}
	if !s.takeTransfer(w, r) {
		return
	}
	defer s.releaseTransfer(r)
	id := r.PathValue("id")
	token := r.Header.Get("X-Upload-Token")
	// Only the token holder may replace an attempt in progress.
	cur, _, err := s.loadSecret(r.Context(), id)
	if s.storeFailure(w, r, err) {
		return
	}
	if err != nil || !cur.HasFile || !tokenMatches(token, cur.UploadHash) {
		apiError(w, http.StatusNotFound, "not_found", "secret not found or invalid upload token")
		return
	}
	attempt, ok := s.claimUpload(r.Context(), w, id)
	if !ok {
		uploadInProgress(w)
		return
	}
	defer s.releaseUpload(id, attempt)
	var size int64
	var expires time.Time // the record's final expiry, kept with the file
	var tookOver bool
	attemptID := newToken()
	// Atomically move pending -> uploading so only one upload can proceed.
	_, err = updateTyped(r.Context(), s.store, store.KindSecret, id, func(cur *secretRec, rec store.Record) (*secretRec, *time.Time, error) {
		if !cur.HasFile || !tokenMatches(token, cur.UploadHash) {
			return nil, nil, store.ErrNotFound
		}
		now := time.Now()
		tookOver = false
		switch cur.FileState {
		case filePending:
		case fileUploading:
			// An attempt on another instance (one on this instance was
			// stopped by claimUpload and has reverted). A running attempt
			// refreshes UploadProgress while its bytes arrive; once that is
			// older than staleUploadAfter the attempt is presumed dead (its
			// instance crashed, or its revert failed): take over. Should it
			// still be running, it is fenced: it can neither finish nor
			// revert an attempt that is not its own.
			if now.Sub(cur.UploadProgress) < s.staleUploadAfter() {
				return nil, nil, errUploadInProgress
			}
			tookOver = true
		default:
			return nil, nil, errAlreadyUploaded
		}
		size, expires = cur.FileSize, finalExpiry(cur, rec)
		cur.FileState, cur.UploadAttempt, cur.UploadProgress = fileUploading, attemptID, now.UTC()
		return cur, nil, nil
	})
	if err == nil && tookOver {
		slog.WarnContext(r.Context(), "upload: took over a stale upload attempt", "secret", events.Fingerprint(id))
	}
	switch {
	case errors.Is(err, store.ErrNotFound):
		apiError(w, http.StatusNotFound, "not_found", "secret not found or invalid upload token")
		return
	case errors.Is(err, errUploadInProgress):
		uploadInProgress(w)
		return
	case errors.Is(err, errAlreadyUploaded):
		// A retry after a lost 204: the token holder may treat this as done.
		apiError(w, http.StatusConflict, "already_uploaded", "file already uploaded")
		return
	case s.storeFailure(w, r, err):
		return
	}
	detached := context.WithoutCancel(r.Context())
	if r.ContentLength != size {
		s.revertUpload(detached, id, attemptID)
		apiError(w, http.StatusBadRequest, "bad_request", "Content-Length must equal the declared fileSize")
		return
	}
	tb := &trackedBody{r: stoppableBody{ReadCloser: r.Body, a: attempt}}
	body := http.MaxBytesReader(w, tb, size)
	stopProgress := s.reportUploadProgress(detached, id, attemptID, tb)
	perr := s.blobs.Put(r.Context(), id, body, size, expires)
	stopProgress()
	if perr != nil {
		// Hand the secret back to pending (the client disconnected or
		// cancelled, the body was short, a retry superseded this attempt,
		// or the backend failed), so the uploader can retry at once.
		s.revertUpload(detached, id, attemptID)
		s.uploadFailed(w, r, id, perr, tb, attempt)
		return
	}
	// A reply's request records that the file was stored before the reply
	// can become ready: should the fulfilment below be lost, a request read
	// after the reply is gone (expired or opened) is then settled as
	// fulfilled instead of reopened (settleFulfilling).
	if cur.RequestID != "" && !s.markReplyStored(detached, cur.RequestID, id) {
		if s.revertUpload(detached, id, attemptID) {
			if derr := s.blobs.Delete(detached, id); derr != nil {
				slog.ErrorContext(detached, "blob delete", "secret", events.Fingerprint(id), "err", scrubID(derr, id))
			}
		}
		w.Header().Set("Retry-After", "5")
		apiError(w, http.StatusServiceUnavailable, "unavailable", "storage is temporarily unavailable; try again shortly")
		return
	}
	// Detached: a client that aborts at 100% must not leave the secret
	// "uploading" (every retry would get upload_in_progress until expiry).
	sr, err := s.finishUpload(detached, id, attemptID)
	if err != nil {
		var ok bool
		if sr, ok = s.finishFailed(w, r, id, attemptID, err); !ok {
			return
		}
	}
	if s.metrics != nil {
		s.metrics.FileBytes(size)
	}
	s.emit(r, events.Event{Type: events.SecretFileUploaded, SecretID: id, RequestID: sr.RequestID, Details: map[string]any{"fileSize": size}})
	if sr.RequestID != "" {
		s.requestFulfilled(r, sr.RequestID, id, true)
	}
	w.WriteHeader(http.StatusNoContent)
}

// finalExpiry is when a secret record expires once its file is uploaded:
// a reply waiting for its file expires early (FullExpiry holds the real
// expiry, restored by finishUpload). It never changes after the upload
// (only quarantine shortens it, and the sweeper then deletes the file).
func finalExpiry(sr *secretRec, rec store.Record) time.Time {
	if !sr.FullExpiry.IsZero() {
		return sr.FullExpiry
	}
	return rec.ExpiresAt
}

// staleUploadAfter is how long an "uploading" attempt's UploadProgress may
// be unchanged before the upload-token holder may take over:
// http.transfer_idle_timeout (an attempt making no progress that long has
// been aborted by the server) plus uploadProgressEvery (the progress since
// the last refresh is not recorded yet).
func (s *Server) staleUploadAfter() time.Duration {
	return s.cfg.HTTP.TransferIdleTimeout.D() + s.uploadProgressEvery()
}

// uploadProgressEvery is how often a running upload records that it is
// making progress: often enough to keep a slow upload from being taken
// over, rarely enough not to be a store write per chunk.
func (s *Server) uploadProgressEvery() time.Duration {
	return s.cfg.HTTP.TransferIdleTimeout.D() / 4
}

// reportUploadProgress refreshes the attempt's UploadProgress every
// uploadProgressEvery while its body has delivered bytes since the last
// refresh, so that an attempt on another instance does not take over an
// upload that is slow but alive (staleUploadAfter). It stops when the
// returned func is called (which waits for it), or when the attempt is no
// longer the current one.
func (s *Server) reportUploadProgress(ctx context.Context, id, attempt string, tb *trackedBody) (stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(s.uploadProgressEvery())
		defer tick.Stop()
		var last int64
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
			n := tb.read.Load()
			if n == last {
				continue // no progress: let the attempt age
			}
			last = n
			_, err := updateTyped(ctx, s.store, store.KindSecret, id, func(cur *secretRec, _ store.Record) (*secretRec, *time.Time, error) {
				if cur.FileState != fileUploading || cur.UploadAttempt != attempt {
					return nil, nil, errSkip
				}
				cur.UploadProgress = time.Now().UTC()
				return cur, nil, nil
			})
			switch {
			case errors.Is(err, errSkip) || errors.Is(err, store.ErrNotFound):
				return // finished, reverted, taken over or deleted
			case err != nil && ctx.Err() == nil:
				// The next tick tries again; a takeover meanwhile is fenced.
				slog.WarnContext(ctx, "upload: could not record progress", "secret", events.Fingerprint(id), "err", scrubID(err, id))
			}
		}
	}()
	return func() {
		cancel()
		<-done
	}
}

// finishUpload moves an uploaded secret from uploading (by attempt) to
// ready: it gets its full lifetime back. The upload token hash stays, so a
// retried PUT after a lost 204 is told already_uploaded rather than
// not_found. errNotReady: the attempt is no longer the current one.
func (s *Server) finishUpload(ctx context.Context, id, attempt string) (*secretRec, error) {
	var out *secretRec
	_, err := s.store.Update(ctx, store.KindSecret, id, func(rec store.Record) (*store.Record, error) {
		cur, err := decodeRec[secretRec](rec)
		if err != nil {
			return nil, &corruptError{kind: store.KindSecret, id: id, err: err}
		}
		if cur.FileState != fileUploading || cur.UploadAttempt != attempt {
			return nil, errNotReady
		}
		cur.FileState, cur.UploadAttempt, cur.UploadProgress = fileReady, "", time.Time{}
		if !cur.FullExpiry.IsZero() {
			rec.ExpiresAt, cur.FullExpiry = cur.FullExpiry, time.Time{}
		}
		// Owner: records created by older versions were indexed as
		// pending uploads; the index is no longer used.
		rec.Owner, rec.Data = "", encodeRec(cur)
		out = cur
		return &rec, nil
	})
	return out, err
}

// finishFailed handles a failed uploading -> ready update after the blob
// was stored. It returns the record and true when the update did apply
// after all (unknown outcome); otherwise it has answered the request.
func (s *Server) finishFailed(w http.ResponseWriter, r *http.Request, id, attempt string, err error) (*secretRec, bool) {
	detached := context.WithoutCancel(r.Context())
	dropBlob := func() {
		if derr := s.blobs.Delete(detached, id); derr != nil {
			slog.ErrorContext(detached, "blob delete", "secret", events.Fingerprint(id), "err", scrubID(derr, id))
		}
	}
	switch {
	case errors.Is(err, store.ErrNotFound):
		// Revoked, expired or past limits.upload_window meanwhile.
		dropBlob()
		apiError(w, http.StatusNotFound, "not_found", "secret not found — it was revoked or expired during the upload")
		return nil, false
	case errors.Is(err, errNotReady):
		// Another attempt took over meanwhile. The stored file may be
		// that attempt's (or, ready, the secret's): never delete it.
		if cur, _, gerr := s.loadSecret(detached, id); gerr == nil && cur.FileState == fileReady {
			apiError(w, http.StatusConflict, "already_uploaded", "file already uploaded")
			return nil, false
		}
		uploadInProgress(w)
		return nil, false
	}
	// A store failure: did the update apply anyway (unknown outcome)?
	if cur, _, gerr := s.loadSecret(detached, id); gerr == nil && cur.FileState == fileReady {
		return cur, true
	}
	// Otherwise hand the secret back to pending so a retry can start over;
	// the blob is dropped only once that is certain (a ready record must
	// never lose its file).
	if s.revertUpload(detached, id, attempt) {
		dropBlob()
	}
	s.storeFailure(w, r, err)
	return nil, false
}

// revertUpload hands a secret whose upload (by attempt) failed back to
// pending, retrying store failures. It reports whether this reverted it
// (false when another attempt has taken over meanwhile). Should it fail
// for good, the secret stays "uploading" until a later attempt takes over
// (staleUploadAfter).
func (s *Server) revertUpload(ctx context.Context, id, attempt string) bool {
	err := s.retryDetached(ctx, func(ctx context.Context) error {
		_, err := updateTyped(ctx, s.store, store.KindSecret, id, func(cur *secretRec, _ store.Record) (*secretRec, *time.Time, error) {
			if cur.FileState != fileUploading || cur.UploadAttempt != attempt {
				return nil, nil, errSkip
			}
			cur.FileState, cur.UploadAttempt, cur.UploadProgress = filePending, "", time.Time{}
			return cur, nil, nil
		})
		return err
	})
	if err != nil && !errors.Is(err, errSkip) && !errors.Is(err, store.ErrNotFound) {
		slog.ErrorContext(ctx, "upload: revert to pending", "secret", events.Fingerprint(id), "err", scrubID(err, id))
	}
	return err == nil
}

// trackedBody records how a request body was read: bytes and the first
// error (io.EOF included), to tell client failures from backend ones.
type trackedBody struct {
	r    io.Reader
	read atomic.Int64 // bytes so far (also read by reportUploadProgress)
	err  error
}

func (b *trackedBody) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	b.read.Add(int64(n))
	if err != nil && b.err == nil {
		b.err = err
	}
	return n, err
}

func (b *trackedBody) Close() error { return nil } // the server closes r.Body

// uploadFailed answers a failed blob Put. Only a client-side failure (the
// body was short, too long, too slow, or the client went away) is the
// client's fault (400 / 408); a full disk is 507 and any other backend
// failure 503, so clients retry those instead of giving up.
func (s *Server) uploadFailed(w http.ResponseWriter, r *http.Request, id string, perr error, tb *trackedBody, a *uploadAttempt) {
	ctx := r.Context()
	var mbe *http.MaxBytesError
	clientErr := tb.err != nil && !errors.Is(tb.err, io.EOF)
	switch {
	case a.stopped.Load():
		slog.DebugContext(ctx, "upload superseded by a retry", "secret", events.Fingerprint(id))
		uploadInProgress(w)
	case clientErr && (errors.Is(tb.err, errTooSlow) || isTimeout(tb.err)):
		slog.InfoContext(ctx, "upload too slow", "secret", events.Fingerprint(id), "err", scrubID(tb.err, id))
		apiError(w, http.StatusRequestTimeout, "too_slow",
			"the upload was too slow (below limits.min_transfer_bytes_per_sec, or stalled); retry on a faster connection")
	case clientErr || errors.As(perr, &mbe):
		if ctx.Err() != nil {
			s.clientGone(r, context.Canceled)
		}
		slog.DebugContext(ctx, "upload failed (client)", "secret", events.Fingerprint(id), "err", scrubID(perr, id))
		apiError(w, http.StatusBadRequest, "bad_request", "upload failed or incomplete")
	case errors.Is(perr, syscall.ENOSPC) || errors.Is(perr, store.ErrStorageFull):
		slog.ErrorContext(ctx, "upload: file storage full", "secret", events.Fingerprint(id), "err", scrubID(perr, id))
		apiError(w, http.StatusInsufficientStorage, "storage_full", "storage is full; try again later")
	default:
		slog.ErrorContext(ctx, "upload: file storage failed", "secret", events.Fingerprint(id), "err", scrubID(perr, id))
		w.Header().Set("Retry-After", "5")
		apiError(w, http.StatusServiceUnavailable, "unavailable", "file storage is temporarily unavailable; try again shortly")
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.Is(err, os.ErrDeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout())
}

// uploadInProgress answers a retry while another attempt still holds the
// file: the client may try again shortly.
func uploadInProgress(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "2")
	apiError(w, http.StatusConflict, "upload_in_progress", "another upload of this file is in progress; retry shortly")
}

func (s *Server) downloadFile(w http.ResponseWriter, r *http.Request) {
	if s.blobs == nil {
		apiError(w, http.StatusNotFound, "not_found", "file uploads are disabled")
		return
	}
	if r.Method != http.MethodHead {
		if !s.takeTransfer(w, r) {
			return
		}
		defer s.releaseTransfer(r)
	}
	id := r.PathValue("id")
	token := r.Header.Get("X-Download-Token")
	sr, _, err := s.loadSecret(r.Context(), id)
	if s.storeFailure(w, r, err) {
		return
	}
	if err != nil || !sr.HasFile {
		apiError(w, http.StatusNotFound, "not_found", "file not found")
		return
	}
	if c := s.auth.Caller(r); c != nil && c.Service && (sr.RequireAuth || sr.Restricted) {
		s.denyOpen(w, r, id, errAuthRequired) // as for status and open (L7)
		return
	}
	oneTime := sr.OneTime
	switch {
	case oneTime && (sr.FileState != fileClaimed || !tokenMatches(token, sr.ClaimHash)):
		apiError(w, http.StatusNotFound, "not_found", "file not found or link already used")
		return
	case !oneTime && (sr.DownloadToken == "" || subtle.ConstantTimeCompare([]byte(token), []byte(sr.DownloadToken)) != 1):
		// Checked before the file state, so a request without the token
		// learns nothing about the secret (not even that it exists).
		apiError(w, http.StatusNotFound, "not_found", "file not found or invalid download token")
		return
	case !oneTime && sr.FileState != fileReady:
		apiError(w, http.StatusConflict, "not_ready", "file is still being uploaded")
		return
	}
	if oneTime && r.Method != http.MethodHead {
		// Consume the single-use token atomically before streaming, so
		// concurrent requests with the same token can't each get the file.
		if _, uerr := updateTyped(r.Context(), s.store, store.KindSecret, id, func(cur *secretRec, _ store.Record) (*secretRec, *time.Time, error) {
			if cur.FileState != fileClaimed || !tokenMatches(token, cur.ClaimHash) {
				return nil, nil, store.ErrNotFound
			}
			cur.ClaimHash = nil // claimed and consumed: deleted when the transfer ends
			return cur, nil, nil
		}); uerr != nil {
			if s.storeFailure(w, r, uerr) {
				return
			}
			apiError(w, http.StatusNotFound, "not_found", "file not found or link already used")
			return
		}
	}
	rc, size, err := s.blobs.Get(r.Context(), id)
	if err != nil {
		if oneTime && r.Method != http.MethodHead { // nothing was sent: let the recipient retry
			rerr := s.retryDetached(r.Context(), func(ctx context.Context) error {
				_, uerr := updateTyped(ctx, s.store, store.KindSecret, id, func(cur *secretRec, _ store.Record) (*secretRec, *time.Time, error) {
					cur.ClaimHash = hashToken(token)
					return cur, nil, nil
				})
				return uerr
			})
			if rerr != nil && !errors.Is(rerr, store.ErrNotFound) {
				slog.ErrorContext(r.Context(), "download: restore the claim", "secret", events.Fingerprint(id), "err", scrubID(rerr, id))
			}
		}
		switch {
		case errors.Is(err, blob.ErrNotFound):
			// The record exists but its file is gone (e.g. a failed upload
			// cleanup): really missing.
			slog.ErrorContext(r.Context(), "blob missing for a ready secret", "secret", events.Fingerprint(id))
			apiError(w, http.StatusNotFound, "not_found", "file not found")
		case s.clientGone(r, err):
			apiError(w, http.StatusServiceUnavailable, "unavailable", "request cancelled")
		default:
			// A file storage outage is not a missing file: the claim was
			// restored, so the recipient can retry.
			slog.ErrorContext(r.Context(), "blob get", "secret", events.Fingerprint(id), "err", scrubID(err, id))
			w.Header().Set("Retry-After", "5")
			apiError(w, http.StatusServiceUnavailable, "unavailable", "file storage is temporarily unavailable; try again shortly")
		}
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	if r.Method == http.MethodHead { // never consumes a one-time file
		_ = rc.Close() // read-only: Close cannot lose data
		return
	}
	_, copyErr := io.Copy(w, rc)
	_ = rc.Close() // read-only: Close cannot lose data
	if !oneTime {
		return
	}
	// One-time: delete the secret and blob once the transfer ends, whether or
	// not it completed — the claim token is single-use. Store blips are
	// retried: a lost delete would keep the burned file until expiry.
	ctx := context.WithoutCancel(r.Context())
	derr := s.retryDetached(ctx, func(ctx context.Context) error {
		_, err := s.store.Update(ctx, store.KindSecret, id, func(cur store.Record) (*store.Record, error) {
			c, err := decodeRec[secretRec](cur)
			if err != nil || c.FileState != fileClaimed || c.ClaimHash != nil {
				return nil, store.ErrNotFound
			}
			return nil, nil
		})
		return err
	})
	if errors.Is(derr, store.ErrNotFound) {
		return // already handled by a concurrent download
	}
	if err := s.blobs.Delete(ctx, id); err != nil {
		slog.ErrorContext(ctx, "blob delete", "secret", events.Fingerprint(id), "err", scrubID(err, id))
	}
	if derr != nil {
		// The burned record stays until it expires; the sweeper then
		// treats it as burned and releases its quota (not released here,
		// or it would be released twice).
		slog.ErrorContext(ctx, "one-time download: could not delete the burned secret; the sweeper removes it at expiry",
			"secret", events.Fingerprint(id), "err", scrubID(derr, id))
	} else {
		s.releaseSecret(ctx, sr)
	}
	s.updateReceipt(ctx, sr.ReceiptID, func(rr *receiptRec) { rr.Status = statusBurned })
	s.emit(r, events.Event{Type: events.SecretDeleted, SecretID: id, RequestID: sr.RequestID,
		Details: map[string]any{"reason": events.ReasonBurned, "complete": copyErr == nil}})
}

// deleteSecret removes a secret (and blob) for revocation.
func (s *Server) deleteSecret(r *http.Request, id, reason string) (*secretRec, error) {
	rec, err := s.store.Delete(r.Context(), store.KindSecret, id)
	if err != nil {
		return nil, err
	}
	sr, err := decodeRec[secretRec](rec)
	if err != nil {
		return nil, err
	}
	if sr.HasFile && s.blobs != nil {
		if err := s.blobs.Delete(context.WithoutCancel(r.Context()), id); err != nil {
			slog.Error("blob delete", "secret", events.Fingerprint(id), "err", scrubID(err, id))
		}
	}
	s.releaseSecret(r.Context(), sr)
	s.emit(r, events.Event{Type: events.SecretDeleted, SecretID: id, RequestID: sr.RequestID, Details: map[string]any{"reason": reason}})
	return sr, nil
}

// deleteByUploadToken deletes a file secret for its creator, who holds the
// upload token (DELETE /api/secrets/{id}, X-Upload-Token): the web app's
// "Start over" after a failed or abandoned upload, which works without a
// read receipt. Any file state is accepted: the creator may have missed
// the answer of an upload that did finish. A reply's request reopens.
func (s *Server) deleteByUploadToken(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	token := r.Header.Get("X-Upload-Token")
	if token == "" {
		apiError(w, http.StatusUnauthorized, "unauthorized", "missing X-Upload-Token")
		return
	}
	var gone secretRec
	_, err := updateTyped(r.Context(), s.store, store.KindSecret, id, func(cur *secretRec, _ store.Record) (*secretRec, *time.Time, error) {
		if !cur.HasFile || !tokenMatches(token, cur.UploadHash) {
			return nil, nil, store.ErrNotFound
		}
		gone = *cur
		return nil, nil, nil // delete
	})
	if s.storeFailure(w, r, err) {
		return
	}
	if err != nil {
		apiError(w, http.StatusNotFound, "not_found", "secret not found or invalid upload token")
		return
	}
	// An upload still running here ends now (its finish then finds the
	// secret gone and drops its file).
	s.uploadsMu.Lock()
	if a := s.uploads[id]; a != nil {
		a.stop()
	}
	s.uploadsMu.Unlock()
	detached := context.WithoutCancel(r.Context())
	if s.blobs != nil {
		if err := s.blobs.Delete(detached, id); err != nil {
			slog.ErrorContext(detached, "blob delete", "secret", events.Fingerprint(id), "err", scrubID(err, id))
		}
	}
	s.releaseSecret(detached, &gone)
	s.updateReceipt(detached, gone.ReceiptID, func(rr *receiptRec) { rr.Status = statusRevoked })
	s.emit(r, events.Event{Type: events.SecretDeleted, SecretID: id, RequestID: gone.RequestID,
		Details: map[string]any{"reason": events.ReasonRevoked}})
	if gone.RequestID != "" {
		s.reopenRequest(detached, gone.RequestID, id)
	}
	w.WriteHeader(http.StatusNoContent)
}
