package events

import (
	"context"
	"testing"
	"time"
)

func TestBusFanOutInOrderWithDefaults(t *testing.T) {
	t.Parallel()

	var b Bus
	var got []string
	var seen []Event
	for _, name := range []string{"a", "b", "c"} {
		b.Subscribe(HandlerFunc(func(_ context.Context, e Event) {
			got = append(got, name)
			seen = append(seen, e)
		}))
	}
	before := time.Now().UTC()
	b.Emit(context.Background(), Event{Type: SecretCreated, SecretID: "s1"})
	if len(got) != 3 || got[0] != "a" || got[1] != "b" || got[2] != "c" {
		t.Fatalf("delivery order %v", got)
	}
	for _, e := range seen {
		if e.Actor != "anonymous" {
			t.Errorf("default actor %q", e.Actor)
		}
		if e.Time.Before(before.Add(-time.Second)) || e.Time.Location() != time.UTC {
			t.Errorf("time not defaulted to now UTC: %v", e.Time)
		}
		if e.SecretID != "" || e.SecretFingerprint != Fingerprint("s1") || e.Type != SecretCreated {
			t.Errorf("payload changed: %+v", e)
		}
	}
}

func TestBusKeepsExplicitFields(t *testing.T) {
	t.Parallel()

	var b Bus
	var got Event
	b.Subscribe(HandlerFunc(func(_ context.Context, e Event) { got = e }))
	ts := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	b.Emit(context.Background(), Event{Type: AuthLogin, Actor: "a@b.c", Time: ts})
	if got.Actor != "a@b.c" || !got.Time.Equal(ts) {
		t.Fatalf("overwrote explicit fields: %+v", got)
	}
}

func TestBusWithoutSubscribers(t *testing.T) {
	t.Parallel()

	var b Bus
	b.Emit(context.Background(), Event{Type: SecretViewed}) // must not panic
}

func TestWebhookTypesExcludeInternalEvents(t *testing.T) {
	t.Parallel()

	for _, ty := range []Type{AuthLogin, AuthLoginDenied, AuthLogout, AccessDenied, ReceiptViewed, SecretFileUploaded} {
		if WebhookTypes[ty] {
			t.Errorf("%s must not be delivered to webhooks", ty)
		}
	}
	for _, ty := range []Type{SecretCreated, SecretViewed, SecretDeleted, RequestCreated, RequestFulfilled, RequestCancelled, RequestExpired, RequestReopened} {
		if !WebhookTypes[ty] {
			t.Errorf("%s missing from webhook types", ty)
		}
	}
}

// L8: raw IDs never reach handlers; fingerprints match the mail opaque ID
// format (12 hex chars of SHA-256).
func TestEmitFingerprintsIDs(t *testing.T) {
	t.Parallel()

	var b Bus
	var got Event
	b.Subscribe(HandlerFunc(func(_ context.Context, e Event) { got = e }))
	b.Emit(context.Background(), Event{Type: RequestFulfilled, SecretID: "sid", RequestID: "rid",
		Details: map[string]any{"path": "/api/requests/rid/response", "n": 3}})
	if got.SecretID != "" || got.RequestID != "" {
		t.Fatalf("raw IDs delivered: %+v", got)
	}
	if got.SecretFingerprint != Fingerprint("sid") || len(got.SecretFingerprint) != 12 || got.RequestFingerprint != Fingerprint("rid") {
		t.Fatalf("fingerprints: %+v", got)
	}
	if got.Details["path"] != "/api/requests/~"+Fingerprint("rid")+"/response" || got.Details["n"] != 3 {
		t.Fatalf("details: %v", got.Details)
	}
	if again := got.Sanitize(); again.SecretFingerprint != got.SecretFingerprint {
		t.Fatal("Sanitize is not idempotent")
	}
}

// testID is shaped like a secret ID (22 base64url characters).
const testID = "AbCdEfGhIjKlMnOpQrSt-_"

func TestRedactPath(t *testing.T) {
	t.Parallel()

	for in, want := range map[string]string{
		"/api/secrets/abc":          "/api/secrets/~" + Fingerprint("abc"),
		"/api/secrets/abc/file":     "/api/secrets/~" + Fingerprint("abc") + "/file",
		"/api/me/requests/xyz":      "/api/me/requests/~" + Fingerprint("xyz"),
		"/api/secrets":              "/api/secrets",
		"/api/secrets/":             "/api/secrets/",
		"/api/config":               "/api/config",
		"/static/secrets/not-an-id": "/static/secrets/not-an-id",
		// Info 1: empty or "." segments must not hide the ID.
		"/api/secrets//abc/open":                   "/api/secrets//~" + Fingerprint("abc") + "/open",
		"//api//secrets///abc":                     "//api//secrets///~" + Fingerprint("abc"),
		"/api/./requests/./xyz":                    "/api/./requests/./~" + Fingerprint("xyz"),
		"/api/me//secrets/abc":                     "/api/me//secrets/~" + Fingerprint("abc"),
		"/x/../api/secrets/../" + testID + "/open": "/x/../api/secrets/../~" + Fingerprint(testID) + "/open",
		"/anything/" + testID:                      "/anything/~" + Fingerprint(testID),
	} {
		if got := RedactPath(in); got != want {
			t.Errorf("RedactPath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestClip(t *testing.T) {
	t.Parallel()

	if Clip("abc", 3) != "abc" || Clip("abcd", 3) != "abc…" || Clip("aé", 2) != "a…" {
		t.Fatal("Clip")
	}
}

func TestSingleLine(t *testing.T) {
	t.Parallel()

	for in, want := range map[string]string{
		"access_denied":       "access_denied",
		"a\r\nb\nc\rd":        "a  b c d",
		"x\x1b[31my\x00z w é": "x [31my z w é",
	} {
		if got := SingleLine(in); got != want {
			t.Errorf("SingleLine(%q) = %q, want %q", in, got, want)
		}
	}
}
