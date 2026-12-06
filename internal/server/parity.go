package server

// Yopass-parity features (DESIGN §4): creation policies, restricted
// recipients with emailed codes, require-auth secrets, require_for_all,
// API-token scopes, email notifications and request key rotation.

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/HBTGmbH/hush/internal/auth"
	"github.com/HBTGmbH/hush/internal/emailaddr"
	"github.com/HBTGmbH/hush/internal/events"
	"github.com/HBTGmbH/hush/internal/hushcrypto"
	"github.com/HBTGmbH/hush/internal/mail"
	"github.com/HBTGmbH/hush/internal/store"
)

const (
	codeTTL       = 10 * time.Minute
	codeWindow    = 10 * time.Minute
	codeMaxWindow = 3  // codes per secret per window
	codeMaxTotal  = 10 // codes per secret lifetime
	codeMaxFails  = 5  // wrong guesses before the code is burned

	// Across secrets, so one sender can't mail-bomb an address (L2).
	codeCapWindow     = 24 * time.Hour
	codeCapPerAddress = 10  // code mails to one address per window
	codeCapPerSender  = 100 // code mails for one sender's secrets per window
	// notifyCapPerAddress caps notification mails (secret viewed, request
	// answered) to one address per codeCapWindow (L6); smtp.max_per_minute
	// is the global budget.
	notifyCapPerAddress = 50
	maxNotifyLabel      = 100
)

// ---- create-time validation ----

// validRecipient accepts an address under the one shared rule
// (emailaddr.Valid: dot-atom local part, LDH domain labels, ASCII only, so
// IDNs must be entered as punycode) and returns it normalised. The same
// rule applies to ID-token emails, so a recipient can always sign in.
func validRecipient(e string) (string, bool) {
	if !emailaddr.Valid(e) {
		return "", false
	}
	return auth.NormalizeEmail(e), true
}

func validNotifyLabel(l string) bool {
	if !utf8.ValidString(l) || utf8.RuneCountInString(l) > maxNotifyLabel {
		return false
	}
	for _, r := range l {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// createExtras are the §4.4 options shared by secrets and requests.
type createExtras struct {
	RequireAuth bool
	Recipient   string // normalised, "" = not restricted
	Notify      bool
	NotifyLabel string
}

// checkNotify validates "notify" for a caller (secrets and requests).
func (s *Server) checkNotify(caller *auth.User) (int, string, string) {
	switch {
	case !s.cfg.SMTP.Enabled():
		return http.StatusBadRequest, "bad_request", "email notifications are not configured"
	case caller == nil || caller.Service:
		return http.StatusBadRequest, "bad_request", "sign in to get email notifications"
	case !caller.EmailVerified:
		return http.StatusBadRequest, "bad_request", "your email address is not verified; sign in again"
	}
	return 0, "", ""
}

// checkCreateExtras validates the secret-create options (DESIGN §4.4).
func (s *Server) checkCreateExtras(caller *auth.User, req createSecretReq) (createExtras, int, string, string) {
	var x createExtras
	if s.cfg.Policy.ForceOneTime && !req.OneTime {
		return x, http.StatusBadRequest, "bad_request", "this server only allows one-time secrets"
	}
	if req.RequireAuth && !s.cfg.Auth.Enabled {
		return x, http.StatusBadRequest, "bad_request", "requireAuth needs sign-in to be enabled"
	}
	x.RequireAuth = req.RequireAuth
	if req.Recipient != "" {
		if !s.cfg.RestrictedRecipients.Enabled {
			return x, http.StatusBadRequest, "bad_request", "restricted recipients are disabled"
		}
		if caller == nil {
			return x, http.StatusUnauthorized, "unauthorized", "sign in to restrict a secret to a recipient"
		}
		rcpt, ok := validRecipient(req.Recipient)
		if !ok {
			return x, http.StatusBadRequest, "bad_request", "recipient must be a plain email address"
		}
		if !s.auth.Allowed(rcpt) && !s.cfg.RestrictedRecipients.EmailCodes {
			return x, http.StatusBadRequest, "bad_request", "the recipient can't sign in to this server"
		}
		x.Recipient = rcpt
	}
	if req.NotifyLabel != "" && !req.Notify {
		return x, http.StatusBadRequest, "bad_request", "notifyLabel requires notify"
	}
	if req.Notify {
		if st, code, msg := s.checkNotify(caller); st != 0 {
			return x, st, code, msg
		}
		if !s.cfg.Receipts.Enabled {
			return x, http.StatusBadRequest, "bad_request", "notifications need read receipts, which are disabled"
		}
		if !validNotifyLabel(req.NotifyLabel) {
			return x, http.StatusBadRequest, "bad_request", fmt.Sprintf("notifyLabel must be at most %d characters without control characters", maxNotifyLabel)
		}
		x.Notify, x.NotifyLabel = true, req.NotifyLabel
	}
	return x, 0, "", ""
}

// ---- open authorisation (DESIGN §4.5) ----

var (
	errAuthRequired      = errors.New("auth required")
	errRecipientRequired = errors.New("recipient required")
	errNotRecipient      = errors.New("not recipient")
)

type access struct {
	method string // oidc | email_code | "" (unrestricted)
	email  string // viewer email (restricted secrets)
	userID string // viewer subject, if signed in
	pin    string // recipient subject to pin
	sender bool
}

// authorizeOpen decides whether caller may open sr. It never mutates; the
// caller applies pinning inside the same atomic update.
func (s *Server) authorizeOpen(sr *secretRec, id string, caller *auth.User, grantEmail string) (access, error) {
	if sr.Restricted {
		if caller != nil && caller.Service {
			return access{}, errNotRecipient // API tokens can never open restricted secrets
		}
		var p secretPII
		if err := s.openPII(string(store.KindSecret), id, sr.PII, &p); err != nil || p.Recipient == "" {
			slog.Error("restricted secret: recipient unreadable; refusing access", "err", err)
			return access{}, errNotRecipient // fail closed
		}
		if caller != nil {
			if sr.OwnerID != "" && caller.ID == sr.OwnerID {
				return access{method: "oidc", email: caller.Email, userID: caller.ID, sender: true}, nil
			}
			if caller.EmailVerified && auth.EqualEmail(caller.Email, p.Recipient) {
				if sr.RecipientSub != "" && !s.pinMatches(id, sr.RecipientSub, caller.ID) {
					return access{}, errNotRecipient // another account with the same address
				}
				return access{method: "oidc", email: caller.Email, userID: caller.ID, pin: caller.ID}, nil
			}
		}
		if grantEmail != "" && s.cfg.RestrictedRecipients.EmailCodes && auth.EqualEmail(grantEmail, p.Recipient) {
			return access{method: "email_code", email: auth.NormalizeEmail(grantEmail)}, nil
		}
		if caller != nil {
			return access{}, errNotRecipient
		}
		return access{}, errRecipientRequired
	}
	if sr.RequireAuth && (caller == nil || caller.Service) {
		return access{}, errAuthRequired
	}
	if caller == nil && s.cfg.Auth.Enabled && s.cfg.Auth.RequireForAll {
		return access{}, errAuthRequired
	}
	a := access{}
	if caller != nil && !caller.Service {
		a.userID = caller.ID
	}
	return a, nil
}

// denyOpen writes the response for an authorisation error and audits it.
func (s *Server) denyOpen(w http.ResponseWriter, r *http.Request, id string, err error) bool {
	var reason, code, msg string
	var status int
	switch {
	case errors.Is(err, errAuthRequired):
		reason, status, code, msg = "login_required", http.StatusUnauthorized, "unauthorized", "sign in to open this secret"
	case errors.Is(err, errRecipientRequired):
		reason, status, code, msg = "recipient_required", http.StatusUnauthorized, "recipient_required", "this secret is restricted to a specific recipient; sign in to open it"
	case errors.Is(err, errNotRecipient):
		reason, status, code, msg = "not_recipient", http.StatusForbidden, "not_recipient", "this secret is restricted to a different recipient"
	default:
		return false
	}
	details := map[string]any{"reason": reason, "path": r.URL.Path}
	ev := events.Event{Type: events.AccessDenied, SecretID: id, Details: details}
	if c := s.auth.Caller(r); c != nil && c.Service {
		ev.Actor = c.ID
	}
	s.emit(r, ev)
	apiError(w, status, code, msg)
	return true
}

// ---- require_for_all (DESIGN §4.3) ----

var (
	forAllExempt = map[string]bool{
		"GET /api/config": true, "GET /api/me": true,
		"GET /api/requests/{id}": true, "POST /api/requests/{id}/response": true,
		"PUT /api/secrets/{id}/file":         true, // authorised by its upload token
		"POST /api/secrets/{id}/code":        true,
		"POST /api/secrets/{id}/code/verify": true,
	}
	// uploadTokenRoutes are exempt when the request carries an upload token
	// (which they then check): an anonymous responder's "Start over" on a
	// request reply.
	uploadTokenRoutes = map[string]bool{"DELETE /api/secrets/{id}": true}

	serviceRoutes = map[string]bool{
		"POST /api/secrets": true, "POST /api/requests": true,
		"GET /api/receipts": true, "DELETE /api/receipts": true,
		"GET /api/secrets/{id}": true, "POST /api/secrets/{id}/open": true, "GET /api/secrets/{id}/file": true,
	}
	grantRoutes = map[string]bool{
		"GET /api/secrets/{id}": true, "POST /api/secrets/{id}/open": true, "GET /api/secrets/{id}/file": true,
	}
)

// secretIDFromPath extracts {id} from /api/secrets/{id}[/...].
func secretIDFromPath(p string) string {
	rest, ok := strings.CutPrefix(p, "/api/secrets/")
	if !ok {
		return ""
	}
	id, _, _ := strings.Cut(rest, "/")
	return id
}

func (s *Server) requireAll(next http.Handler) http.Handler {
	if !s.cfg.Auth.Enabled || !s.cfg.Auth.RequireForAll {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/") || s.auth.User(r) != nil {
			next.ServeHTTP(w, r)
			return
		}
		_, pattern := s.mux.Handler(r)
		if forAllExempt[pattern] || (uploadTokenRoutes[pattern] && r.Header.Get("X-Upload-Token") != "") {
			next.ServeHTTP(w, r)
			return
		}
		if c := s.auth.Caller(r); c != nil && c.Service && serviceRoutes[pattern] {
			next.ServeHTTP(w, r)
			return
		}
		if grantRoutes[pattern] && s.cfg.RestrictedRecipients.EmailCodes {
			if id := secretIDFromPath(r.URL.Path); id != "" && s.auth.Grant(r, id) != "" {
				next.ServeHTTP(w, r)
				return
			}
		}
		if !s.chargeRejected(w, r) { // rejected requests count against the rate limit
			return
		}
		s.emit(r, events.Event{Type: events.AccessDenied, Details: map[string]any{"reason": "login_required", "path": r.URL.Path}})
		apiError(w, http.StatusUnauthorized, "unauthorized", "sign in required")
	})
}

// ---- email codes (DESIGN §4.5) ----

type codeReq struct {
	Email string `json:"email"`
	Code  string `json:"code,omitempty"`
}

var errSkip = errors.New("skip")

func sixDigits() string {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		panic(err)
	}
	return fmt.Sprintf("%06d", n.Int64())
}

func (s *Server) codesEnabled(w http.ResponseWriter) bool {
	if !s.cfg.RestrictedRecipients.EmailCodes {
		apiError(w, http.StatusNotFound, "not_found", "email codes are disabled")
		return false
	}
	return true
}

// requestCode answers 202 regardless of whether the address is the
// recipient (or the secret exists); the lookup and mail happen in the
// background so neither status, body nor timing tells them apart.
func (s *Server) requestCode(w http.ResponseWriter, r *http.Request) {
	if !s.codesEnabled(w) {
		return
	}
	var req codeReq
	if !decodeJSON(w, r, 4<<10, &req) {
		return
	}
	email, ok := validRecipient(req.Email)
	if !ok || req.Code != "" {
		apiError(w, http.StatusBadRequest, "bad_request", "a plain email address is required")
		return
	}
	id := r.PathValue("id")
	ev := s.eventMeta(r, events.Event{Type: events.SecretCodeRequested, Actor: email, SecretID: id})
	// The work outlives the response: keep the request's values, not its
	// cancellation.
	ctx := context.WithoutCancel(r.Context())
	s.bg.Add(1)
	go func() {
		defer s.bg.Done()
		s.processCodeRequest(ctx, id, email, ev)
	}()
	writeJSON(w, http.StatusAccepted, map[string]any{"status": "accepted"})
}

func (s *Server) processCodeRequest(ctx context.Context, id, email string, ev events.Event) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var code, reason, owner, receipt string
	var exp time.Time
	locked := false
	_, err := updateTyped(ctx, s.store, store.KindSecret, id, func(cur *secretRec, _ store.Record) (*secretRec, *time.Time, error) {
		// Reset on every run (the update is re-run after a conflict).
		code, reason, owner, receipt, exp, locked = "", "", "", "", time.Time{}, false
		if !cur.Restricted {
			reason = "not_restricted"
			return nil, nil, errSkip
		}
		var p secretPII
		if err := s.openPII(string(store.KindSecret), id, cur.PII, &p); err != nil || !auth.EqualEmail(email, p.Recipient) {
			reason = "not_recipient"
			return nil, nil, errSkip
		}
		if s.auth.Allowed(p.Recipient) { // can sign in: the stronger proof is never skipped
			reason = "must_sign_in"
			return nil, nil, errSkip
		}
		now := time.Now()
		recent := cur.CodeSends[:0:0]
		for _, t := range cur.CodeSends {
			if now.Sub(t) < codeWindow {
				recent = append(recent, t)
			}
		}
		if len(recent) >= codeMaxWindow || cur.CodeTotal >= codeMaxTotal {
			reason = "limit"
			return nil, nil, errSkip
		}
		code = sixDigits()
		exp = now.Add(codeTTL)
		cur.CodeMAC, cur.CodeExp, cur.CodeFails = s.codeMAC(id, auth.NormalizeEmail(email), code), exp, 0
		recent = append(recent, now) // recent is a fresh slice (cur.CodeSends[:0:0])
		cur.CodeSends, cur.CodeTotal = recent, cur.CodeTotal+1
		owner, receipt, locked = cur.OwnerID, cur.ReceiptID, cur.CodeTotal == codeMaxTotal
		return cur, nil, nil
	})
	// refundSecret gives the secret its code budget back (no mail went out).
	refundSecret := func() {
		_, rerr := updateTyped(ctx, s.store, store.KindSecret, id, func(cur *secretRec, _ store.Record) (*secretRec, *time.Time, error) {
			cur.CodeMAC, cur.CodeExp = nil, time.Time{}
			if n := len(cur.CodeSends); n > 0 {
				cur.CodeSends = cur.CodeSends[:n-1]
			}
			if cur.CodeTotal > 0 {
				cur.CodeTotal--
			}
			return cur, nil, nil
		})
		if rerr != nil && !errors.Is(rerr, store.ErrNotFound) {
			slog.Error("email code: return the code budget", "err", rerr)
		}
	}
	var capsTaken []string
	if code != "" && err == nil {
		var capped string
		if capped, capsTaken = s.takeCodeMailCaps(ctx, email, owner); capped != "" {
			// Over a cross-secret cap: send nothing (the response was the
			// same 202 anyway) and give the secret its code budget back.
			code, reason, locked = "", "code_mail_capped", false
			ev.Details = map[string]any{"cap": capped}
			refundSecret()
		}
	}
	sent := code != "" && err == nil
	if sent && !s.sendMail(mail.Message{To: email, Event: mail.EventCode,
		Subject: s.cfg.Theme.AppName + ": your verification code",
		Body:    s.codeMailBody(code, exp)}) {
		// Refused synchronously (no mailer, or its queue is full): nothing
		// was sent, so neither the secret's nor the address's or sender's
		// budget is used up. (A later SMTP failure stays counted.)
		sent, reason, locked = false, "mail_not_queued", false
		refundSecret()
		for _, k := range capsTaken {
			s.releaseCap(ctx, k)
		}
	}
	if locked {
		s.updateReceipt(ctx, receipt, func(rr *receiptRec) { rr.CodesExhausted = true })
		s.bus.Emit(ctx, events.Event{Type: events.SecretCodeLocked, Actor: "system", SecretID: id,
			Details: map[string]any{"codes": codeMaxTotal}})
	}
	if err != nil && !errors.Is(err, errSkip) {
		reason = "not_found"
		if !errors.Is(err, store.ErrNotFound) {
			slog.Error("email code", "err", err)
			reason = "error"
		}
	}
	if ev.Details == nil {
		ev.Details = map[string]any{}
	}
	ev.Details["sent"] = sent
	if !sent {
		ev.Details["reason"] = reason
	}
	s.bus.Emit(context.WithoutCancel(ctx), ev) // not bounded by the lookup's timeout
}

// takeCodeMailCaps counts one code mail against the target address and the
// sending account over codeCapWindow. It returns which cap is exhausted
// ("address" or "sender"), or "" when the mail may go out, plus the
// counters it took (to release if the mail is not sent after all). Counter
// IDs are keyed HMACs, so the store holds no addresses. Store errors fail
// open (the per-secret limits still apply).
func (s *Server) takeCodeMailCaps(ctx context.Context, email, owner string) (string, []string) {
	addrKey := s.capKey("addr", auth.NormalizeEmail(email))
	if !s.takeCap(ctx, addrKey, codeCapPerAddress) {
		return "address", nil
	}
	if owner == "" {
		return "", []string{addrKey}
	}
	senderKey := s.capKey("sender", owner)
	if !s.takeCap(ctx, senderKey, codeCapPerSender) {
		s.releaseCap(ctx, addrKey)
		return "sender", nil
	}
	return "", []string{addrKey, senderKey}
}

func (s *Server) capKey(scope, v string) string {
	key, _ := s.piiKey("mailcap", scope)
	m := hmac.New(sha256.New, key)
	m.Write([]byte(v))
	return hex.EncodeToString(m.Sum(nil))
}

type capRec struct {
	N int `json:"n"`
}

// takeCap increments the counter id unless it is at max (fixed 24 h window
// from the first mail).
func (s *Server) takeCap(ctx context.Context, id string, max int) bool {
	for range 3 {
		ok := true
		_, err := updateTyped(ctx, s.store, store.KindMailCap, id, func(cur *capRec, _ store.Record) (*capRec, *time.Time, error) {
			ok = true // reset on every run (the update is re-run after a conflict)
			if cur.N >= max {
				ok = false
				return nil, nil, errSkip
			}
			cur.N++
			return cur, nil, nil
		})
		switch {
		case err == nil || errors.Is(err, errSkip):
			return ok
		case errors.Is(err, store.ErrNotFound):
			err = s.store.Create(ctx, store.Record{Kind: store.KindMailCap, ID: id, Data: encodeRec(capRec{N: 1}),
				ExpiresAt: time.Now().Add(codeCapWindow)})
			if !errors.Is(err, store.ErrExists) {
				if err != nil {
					slog.Error("code mail cap", "err", err)
				}
				return true
			}
		default:
			slog.Error("code mail cap", "err", err)
			return true
		}
	}
	return true
}

func (s *Server) releaseCap(ctx context.Context, id string) {
	_, err := updateTyped(ctx, s.store, store.KindMailCap, id, func(cur *capRec, _ store.Record) (*capRec, *time.Time, error) {
		if cur.N > 0 {
			cur.N--
		}
		return cur, nil, nil
	})
	if err != nil && !errors.Is(err, store.ErrNotFound) { // an expired cap needs no release
		slog.Error("code mail cap: release", "err", err)
	}
}

func (s *Server) verifyCode(w http.ResponseWriter, r *http.Request) {
	if !s.codesEnabled(w) {
		return
	}
	var req codeReq
	if !decodeJSON(w, r, 4<<10, &req) {
		return
	}
	id := r.PathValue("id")
	email, ok := validRecipient(req.Email)
	code := strings.TrimSpace(req.Code)
	const (
		failNoCount = iota
		failCounted
		failBurned
		success
	)
	outcome := failNoCount
	if ok && len(code) == 6 && strings.Trim(code, "0123456789") == "" {
		// The MAC binds the address, so a guess with any other address can
		// never succeed. Every guess at a restricted secret does the same
		// work (decrypt the recipient, compute and compare the MAC, write
		// the record back): the timing doesn't tell whether the address was
		// the recipient's. Only guesses with the recipient's address count
		// against the code (codeMaxFails), so a stranger guessing addresses
		// can't burn the recipient's code.
		mac := s.codeMAC(id, auth.NormalizeEmail(email), code)
		_, err := updateTyped(r.Context(), s.store, store.KindSecret, id, func(cur *secretRec, _ store.Record) (*secretRec, *time.Time, error) {
			outcome = failNoCount
			if !cur.Restricted {
				return nil, nil, errSkip
			}
			var p secretPII
			recipient := ""
			if s.openPII(string(store.KindSecret), id, cur.PII, &p) == nil {
				recipient = p.Recipient // unreadable (session_key changed?): matches no address
			}
			want := cur.CodeMAC
			if want == nil {
				want = make([]byte, len(mac)) // compare anyway: equal work
			}
			match := hmac.Equal(mac, want)
			if !auth.EqualEmail(email, recipient) || s.auth.Allowed(recipient) ||
				cur.CodeMAC == nil || !time.Now().Before(cur.CodeExp) {
				return cur, nil, nil // not counted; written back unchanged
			}
			if !match {
				cur.CodeFails++
				outcome = failCounted
				if cur.CodeFails >= codeMaxFails {
					cur.CodeMAC, cur.CodeExp, cur.CodeFails = nil, time.Time{}, 0
					outcome = failBurned
				}
				return cur, nil, nil
			}
			cur.CodeMAC, cur.CodeExp, cur.CodeFails = nil, time.Time{}, 0 // single use
			outcome = success
			return cur, nil, nil
		})
		// A failed write consumed nothing: never grant access on it (the
		// code would stay valid), and never call an outage a wrong code.
		if err != nil && !errors.Is(err, errSkip) && !errors.Is(err, store.ErrNotFound) && s.storeFailure(w, r, err) {
			return
		}
	}
	if outcome == success {
		if err := s.auth.SetGrant(w, r, id, email); err != nil {
			apiError(w, http.StatusInternalServerError, "internal", "could not issue access")
			return
		}
		s.emit(r, events.Event{Type: events.SecretCodeVerified, Actor: email, SecretID: id})
		w.WriteHeader(http.StatusNoContent)
		return
	}
	details := map[string]any{"counted": outcome != failNoCount}
	if outcome == failBurned {
		details["burned"] = true
	}
	actor := email
	if actor == "" {
		actor = "anonymous"
	}
	s.emit(r, events.Event{Type: events.SecretCodeFailed, Actor: actor, SecretID: id, Details: details})
	apiError(w, http.StatusForbidden, "invalid_code", "the code is invalid or has expired")
}

// ---- notifications (DESIGN §4.6) ----

// opaqueID is the identifier mails carry: it can't be used to fetch
// anything. It is the same fingerprint audit lines and webhooks carry.
func opaqueID(id string) string { return events.Fingerprint(id) }

// homeURL is the UI that notification mails point creators to:
// frontend_url (where they sign in), else links_url, else public_url.
func (s *Server) homeURL() string {
	for _, u := range []string{s.cfg.FrontendURL, s.cfg.LinksURL} {
		if u != "" {
			return strings.TrimRight(u, "/")
		}
	}
	return strings.TrimRight(s.cfg.PublicURL, "/")
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func mailTime(t time.Time) string { return t.UTC().Format(time.RFC1123Z) }

func (s *Server) sendMail(m mail.Message) bool {
	if s.mailer == nil {
		slog.Warn("mail not sent: smtp is not configured on this instance", "event", m.Event)
		return false
	}
	return s.mailer.Send(m)
}

// notifyBudget takes one notification mail from the address's budget; over
// it, the mail is dropped (logged and counted, never queued).
func (s *Server) notifyBudget(ctx context.Context, email, event string) bool {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if s.takeCap(ctx, s.capKey("notify", auth.NormalizeEmail(email)), notifyCapPerAddress) {
		return true
	}
	slog.Warn("notification mail dropped: per-address budget exhausted", "event", event)
	if s.metrics != nil {
		s.metrics.EmailResult(event, mail.OutcomeDropped)
	}
	return false
}

func (s *Server) codeMailBody(code string, exp time.Time) string {
	return fmt.Sprintf("Your verification code for %s is:\n\n    %s\n\nIt expires at %s and works once.\nIf you did not ask for it, ignore this mail.\n",
		s.cfg.Theme.AppName, code, mailTime(exp))
}

// notifySecretViewed sends the first-view mail described by n (already
// removed from the receipt). Never mails a link, key, secret ID or IP.
func (s *Server) notifySecretViewed(ctx context.Context, secretID string, rr *receiptRec, n notifyPII, viewedAt time.Time) {
	var b strings.Builder
	b.WriteString("A secret you shared was viewed.\n\n")
	if n.Label != "" {
		fmt.Fprintf(&b, "Label: %s\n", n.Label)
	}
	kind := "text"
	if rr.HasFile {
		kind = "file"
	}
	fmt.Fprintf(&b, "Kind: %s\nOne-time: %s\nCreated: %s\nViewed: %s\nID: %s\n", kind, yesNo(rr.OneTime),
		mailTime(rr.CreatedAt), mailTime(viewedAt), opaqueID(secretID))
	if u := s.homeURL(); u != "" {
		fmt.Fprintf(&b, "\n%s\n", u)
	}
	if !s.notifyBudget(ctx, n.Email, "secret.viewed") {
		return
	}
	s.sendMail(mail.Message{To: n.Email, Event: "secret.viewed", Subject: s.cfg.Theme.AppName + ": your secret was viewed", Body: b.String()})
}

func (s *Server) notifyRequestFulfilled(ctx context.Context, requestID string, rq *requestRec, n notifyPII, hasFile bool, at time.Time) {
	var b strings.Builder
	b.WriteString("A secret request you created was answered.\n\n")
	kind := "text"
	if hasFile {
		kind = "file"
	}
	fmt.Fprintf(&b, "Kind: %s\nCreated: %s\nAnswered: %s\nID: %s\n", kind, mailTime(rq.CreatedAt), mailTime(at), opaqueID(requestID))
	if u := s.homeURL(); u != "" {
		fmt.Fprintf(&b, "\n%s/request\n", u)
	}
	if !s.notifyBudget(ctx, n.Email, "request.fulfilled") {
		return
	}
	s.sendMail(mail.Message{To: n.Email, Event: "request.fulfilled", Subject: s.cfg.Theme.AppName + ": your request was answered", Body: b.String()})
}

// requestFulfilled records a request's fulfilment, emits request.fulfilled
// and sends (at most once) the requester's notification. For a file reply
// it moves the request from fulfilling to fulfilled; that update is
// retried on store failures (settleFulfilling heals it later otherwise).
func (s *Server) requestFulfilled(r *http.Request, id, secretID string, hasFile bool) {
	var taken []byte
	changed := !hasFile // a text reply was marked fulfilled when it was stored
	var rq *requestRec
	err := s.retryDetached(r.Context(), func(ctx context.Context) error {
		var err error
		rq, err = updateTyped(ctx, s.store, store.KindRequest, id, func(cur *requestRec, _ store.Record) (*requestRec, *time.Time, error) {
			taken = nil
			if cur.ResponseSecretID != secretID {
				return nil, nil, errSkip // cancelled or reopened meanwhile
			}
			if hasFile {
				if cur.Status != reqFulfilling {
					return nil, nil, errSkip // already settled
				}
				now := time.Now().UTC()
				cur.Status, cur.FulfilledAt = reqFulfilled, &now
				cur.Label, cur.Note = nil, nil
			}
			taken, cur.Notify = cur.Notify, nil // removed whether or not sending works
			if !hasFile && taken == nil {
				return nil, nil, errSkip
			}
			return cur, nil, nil
		})
		return err
	})
	if hasFile {
		switch {
		case err == nil:
			changed = true
		case errors.Is(err, errSkip) || errors.Is(err, store.ErrNotFound):
		default:
			slog.ErrorContext(r.Context(), "request fulfilment: could not mark the request fulfilled; it is settled when next read",
				"request", events.Fingerprint(id), "err", scrubID(err, id))
		}
	}
	if changed {
		s.emit(r, events.Event{Type: events.RequestFulfilled, RequestID: id, SecretID: secretID, Details: map[string]any{"hasFile": hasFile}})
	}
	if err != nil || taken == nil {
		return
	}
	var n notifyPII
	if err := s.openPII(string(store.KindRequest), id, taken, &n); err != nil {
		slog.ErrorContext(r.Context(), "request notification: address unreadable (session_key changed?)", "err", err)
		return
	}
	s.notifyRequestFulfilled(r.Context(), id, rq, n, hasFile, time.Now())
}

// ---- request key rotation (DESIGN §4.7) ----

func (s *Server) replaceRequestKey(w http.ResponseWriter, r *http.Request) {
	if s.readOnly(w) {
		return
	}
	id, _, ok := s.requestWithToken(w, r)
	if !ok {
		return
	}
	var req struct {
		PublicKey string `json:"publicKey"`
	}
	if !decodeJSON(w, r, 4<<10, &req) {
		return
	}
	pk, err := hushcrypto.DecodeB64Strict(req.PublicKey)
	if err != nil || !validRequestPublicKey(pk) {
		apiError(w, http.StatusBadRequest, "bad_request", errRequestPublicKey)
		return
	}
	_, err = updateTyped(r.Context(), s.store, store.KindRequest, id, func(cur *requestRec, _ store.Record) (*requestRec, *time.Time, error) {
		if cur.effectiveStatus() != reqOpen {
			return nil, nil, errConflict
		}
		cur.PublicKey = pk
		cur.KeyVersion = cur.keyVersion() + 1 // atomically, with the key
		return cur, nil, nil
	})
	switch {
	case errors.Is(err, errConflict):
		apiError(w, http.StatusConflict, "conflict", "the key can only be replaced while the request is open")
		return
	case s.storeFailure(w, r, err):
		return
	case err != nil:
		apiError(w, http.StatusNotFound, "not_found", "request not found")
		return
	}
	s.emit(r, events.Event{Type: events.RequestKeyReplaced, RequestID: id})
	w.WriteHeader(http.StatusNoContent)
}
