// Package events is the in-process event bus that fans lifecycle events
// out to the audit log, webhooks and metrics.
package events

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

type Type string

const (
	SecretCreated      Type = "secret.created"
	SecretFileUploaded Type = "secret.file_uploaded"
	SecretViewed       Type = "secret.viewed"
	SecretDeleted      Type = "secret.deleted"
	ReceiptViewed      Type = "receipt.viewed"
	RequestCreated     Type = "request.created"
	RequestFulfilled   Type = "request.fulfilled"
	RequestCancelled   Type = "request.cancelled"
	RequestExpired     Type = "request.expired"
	// RequestReopened: a file reply did not finish uploading within
	// limits.upload_window (or was deleted); the reply is gone and the request
	// accepts responses again.
	RequestReopened Type = "request.reopened"
	AuthLogin       Type = "auth.login"
	AuthLoginDenied Type = "auth.login_denied"
	AuthLogout      Type = "auth.logout"
	AccessDenied    Type = "access.denied"
	// AuditSuppressed summarises denial events dropped by the per-client
	// audit rate limit (details: suppressed count, window).
	AuditSuppressed Type = "audit.suppressed"

	// Restricted recipients: emailed one-time codes.
	SecretCodeRequested Type = "secret.code_requested" //nolint:gosec // G101: an event type name, not a credential
	SecretCodeVerified  Type = "secret.code_verified"
	SecretCodeFailed    Type = "secret.code_failed"
	// SecretCodeLocked: the secret's lifetime budget of email codes is used
	// up (logged once); its recipient can no longer get codes.
	SecretCodeLocked Type = "secret.code_locked"
	// RequestKeyReplaced: the requester rotated the request's public key.
	RequestKeyReplaced Type = "request.key_replaced"
)

// WebhookTypes are the events delivered to webhooks.
var WebhookTypes = map[Type]bool{
	SecretCreated: true, SecretViewed: true, SecretDeleted: true,
	RequestCreated: true, RequestFulfilled: true, RequestCancelled: true, RequestExpired: true, RequestReopened: true,
}

// Deletion reasons for SecretDeleted.
const (
	ReasonBurned  = "burned"
	ReasonRevoked = "revoked"
	ReasonExpired = "expired"
)

type Event struct {
	Time      time.Time `json:"time"`
	Type      Type      `json:"event"`
	Actor     string    `json:"actor"` // email or "anonymous" / "system"
	IP        string    `json:"ip,omitempty"`
	UserAgent string    `json:"userAgent,omitempty"`
	// SecretID and RequestID are the raw identifiers. They are bearer
	// capabilities (a secret ID plus the link key opens it, a request ID lets
	// anyone respond), so they never leave the process: Emit replaces them
	// with their fingerprints, and they are never serialised.
	SecretID           string         `json:"-"`
	RequestID          string         `json:"-"`
	SecretFingerprint  string         `json:"secretFingerprint,omitempty"`
	RequestFingerprint string         `json:"requestFingerprint,omitempty"`
	Details            map[string]any `json:"details,omitempty"`
}

// Fingerprint is the public handle for a secret or request ID in logs,
// audit lines, webhooks and mails: hex(SHA-256(id))[:12]. It correlates
// events without revealing the ID.
func Fingerprint(id string) string {
	if id == "" {
		return ""
	}
	h := sha256.Sum256([]byte(id))
	return hex.EncodeToString(h[:])[:12]
}

// MaxFieldBytes bounds attacker-controlled strings (User-Agent, request
// path, IdP error) in events so one request can't write huge audit lines.
const MaxFieldBytes = 256

// SingleLine replaces line breaks and other control characters in s with
// spaces, so attacker-supplied text (an identity provider's error) is one
// line in any log format. The handlers escape them too; this doesn't rely
// on that.
func SingleLine(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		return r
	}, s)
}

// Clip shortens s to at most n bytes on a rune boundary, adding "…" when cut.
func Clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}

// RedactPath replaces secret and request IDs in an API path with their
// fingerprints, e.g. /api/secrets/<id>/open -> /api/secrets/~3f2a.../open.
// Empty and "." segments are skipped when matching (so /api/secrets//<id>
// is redacted too), and every ID-shaped segment (idLen base64url
// characters, the shape of every secret and request ID) is redacted
// wherever it appears, so no spelling of a path leaks a raw ID.
func RedactPath(p string) string {
	segs := strings.Split(p, "/")
	var prev [2]string // the last two meaningful segments
	for i, seg := range segs {
		if seg == "" || seg == "." {
			continue
		}
		afterCollection := (prev[1] == "secrets" || prev[1] == "requests") && (prev[0] == "api" || prev[0] == "me")
		prev[0], prev[1] = prev[1], seg
		if (afterCollection && seg != "..") || idShaped(seg) {
			segs[i] = "~" + Fingerprint(seg)
		}
	}
	return strings.Join(segs, "/")
}

// idLen is the length of a secret or request ID (128 bits, base64url).
const idLen = 22

func idShaped(s string) bool {
	if len(s) != idLen {
		return false
	}
	for _, c := range []byte(s) {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// Sanitize returns e as it may leave the process: raw IDs replaced by
// fingerprints, IDs in a "path" detail redacted, and attacker-controlled
// strings clipped. It is idempotent; Emit applies it before any handler.
func (e Event) Sanitize() Event {
	if e.SecretID != "" {
		e.SecretFingerprint, e.SecretID = Fingerprint(e.SecretID), ""
	}
	if e.RequestID != "" {
		e.RequestFingerprint, e.RequestID = Fingerprint(e.RequestID), ""
	}
	e.UserAgent = Clip(e.UserAgent, MaxFieldBytes)
	if len(e.Details) > 0 {
		d := make(map[string]any, len(e.Details))
		for k, v := range e.Details {
			if s, ok := v.(string); ok {
				if k == "path" {
					s = RedactPath(s)
				}
				v = Clip(s, MaxFieldBytes)
			}
			d[k] = v
		}
		e.Details = d
	}
	return e
}

type Handler interface {
	Handle(context.Context, Event)
}

type HandlerFunc func(context.Context, Event)

func (f HandlerFunc) Handle(ctx context.Context, e Event) { f(ctx, e) }

// Bus delivers events synchronously to handlers. Handlers that do slow work
// (webhooks) must queue internally.
type Bus struct{ handlers []Handler }

func (b *Bus) Subscribe(h Handler) { b.handlers = append(b.handlers, h) }

func (b *Bus) Emit(ctx context.Context, e Event) {
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	if e.Actor == "" {
		e.Actor = "anonymous"
	}
	e = e.Sanitize()
	for _, h := range b.handlers {
		h.Handle(ctx, e)
	}
}
