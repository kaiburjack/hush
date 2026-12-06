package auth

import (
	"net/url"
	"strings"
	"testing"
	"time"
)

// FuzzSafeNext: whatever a browser navigates to after SafeNext (tabs and
// newlines stripped, '\' read as '/', leading C0/space trimmed) stays on the
// same origin.
func FuzzSafeNext(f *testing.F) {
	for _, s := range []string{"/x", "//evil", "/\\evil", "/%2F%2Fevil", "/\t/evil", "/x?a=//b", "/.//evil", "/;//evil", "/#\t", "/\r\n/evil"} {
		f.Add(s)
	}
	base, err := url.Parse("https://hush.example/")
	if err != nil {
		f.Fatal(err)
	}
	browser := strings.NewReplacer("\t", "", "\r", "", "\n", "", "\\", "/")
	f.Fuzz(func(t *testing.T, s string) {
		out := SafeNext(s)
		if out == "/" {
			return
		}
		if !strings.HasPrefix(out, "/") || strings.HasPrefix(out, "//") {
			t.Fatalf("SafeNext(%q) = %q", s, out)
		}
		b := strings.TrimLeftFunc(browser.Replace(out), func(r rune) bool { return r <= ' ' })
		u, err := base.Parse(b)
		if err != nil {
			return
		}
		if u.Host != "hush.example" {
			t.Fatalf("SafeNext(%q) = %q -> browser-normalised %q resolves to host %q", s, out, b, u.Host)
		}
	})
}

// FuzzSignerOpen: open never panics, and only the genuine token (or an
// encoding of the same signed payload) opens, yielding the sealed value.
func FuzzSignerOpen(f *testing.F) {
	s := signer{key: []byte("0123456789abcdef0123456789abcdef")}
	want := session{SID: "a", Sub: "b", Email: "c@d"}
	tok, err := s.seal("session", want, time.Hour)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(tok)
	f.Add(tok + "=")
	f.Add("." + tok)
	f.Add(strings.Replace(tok, ".", "..", 1))
	f.Fuzz(func(t *testing.T, in string) {
		var v session
		if s.open("session", in, &v) == nil && v != want {
			t.Fatalf("open(%q) succeeded with %+v", in, v)
		}
		if s.open("login", in, &v) == nil {
			t.Fatalf("a session token opened for another purpose: %q", in)
		}
	})
}
