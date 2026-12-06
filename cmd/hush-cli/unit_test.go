package main

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/HBTGmbH/hush/internal/hushcrypto"
)

func stdB64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func fileMeta(size int64) hushcrypto.FilePayload {
	return hushcrypto.FilePayload{Name: "f", Mime: "application/octet-stream", Size: size, ChunkSize: hushcrypto.DefaultChunkSize, Nonce: hushcrypto.NewFileNonce()}
}

func keysFor(t *testing.T) hushcrypto.Keys {
	k, err := hushcrypto.DeriveKeys(hushcrypto.NewLinkKey(), "", nil)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestParseExpiration(t *testing.T) {
	t.Parallel()

	ok := map[string]int64{"1h": 3600, "1d": 86400, "1w": 604800, "90d": 90 * 86400, "1d12h": 129600, "30s": 30, "2m": 120, "1h1h": 7200, "1w2d3h4m5s": 604800 + 2*86400 + 3*3600 + 4*60 + 5}
	for in, want := range ok {
		got, err := parseExpiration(in)
		if err != nil || got != want {
			t.Errorf("%q: %d %v", in, got, err)
		}
	}
	// Surrounding spaces are trimmed (kept out of the map: a padded key reads like a typo).
	if got, err := parseExpiration(" 1h "); err != nil || got != 3600 {
		t.Errorf("padded: %d %v", got, err)
	}
	for _, bad := range []string{"", "1", "1.5h", "-1h", "0h", "0s0m", "h", "1y", "1H", "1h ", "99999999999999999999h", "15250284452472w", "9223372036854775807s1s", "1h-", "1 h"} {
		if _, err := parseExpiration(bad); err == nil && bad != "1h " {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestFormatSecondsAndHumanBytes(t *testing.T) {
	t.Parallel()

	for in, want := range map[int64]string{3600: "1h", 86400: "1d", 604800: "1w", 90: "90s", 120: "2m", 129600: "36h"} {
		if got := formatSeconds(in); got != want {
			t.Errorf("%d: %s", in, got)
		}
	}
	for in, want := range map[int64]string{0: "0 B", 1023: "1023 B", 1024: "1.0 KiB", 1 << 20: "1.0 MiB", 3 << 30: "3.0 GiB"} {
		if got := humanBytes(in); got != want {
			t.Errorf("%d: %s", in, got)
		}
	}
}

func TestParseLink(t *testing.T) {
	t.Parallel()

	l, err := parseLink("https://hush.example.com/s/AbCdEfGh12345678_-xy#KEY")
	if err != nil || l.base != "https://hush.example.com" || l.id != "AbCdEfGh12345678_-xy" || l.key != "KEY" {
		t.Fatalf("%+v %v", l, err)
	}
	l, err = parseLink("http://localhost:8080/prefix/s/AbCdEfGh12345678/")
	if err != nil || l.base != "http://localhost:8080/prefix" || l.key != "" {
		t.Fatalf("%+v %v", l, err)
	}
	for _, bad := range []string{"", "not a url", "ftp://h/s/AbCdEfGh12345678", "https:///s/AbCdEfGh12345678", "https://h/r/AbCdEfGh12345678", "https://h/s/short", "https://h/s/has%20space12345", "https://h/s/../../etc/passwd"} {
		if _, err := parseLink(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestClientValidation(t *testing.T) {
	t.Parallel()

	for _, bad := range []string{"", "hush.example.com", "ftp://h", "https://user:pw@h", "https://h/?q=1", "https://h/#f"} {
		if _, err := newClient(bad, ""); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	for _, okURL := range []string{"https://h", "https://h/", "https://h/sub/", "http://127.0.0.1:1", "http://[::1]:2"} {
		if _, err := newClient(okURL, "tok"); err != nil {
			t.Errorf("%q: %v", okURL, err)
		}
	}
	if _, err := newClient("http://localhost:1", "tok"); err != nil {
		t.Error(err)
	}
	if _, err := newClient("http://10.0.0.1", "tok"); err == nil {
		t.Error("token over plain http to a LAN host accepted")
	}
	c, _ := newClient("https://h/sub/", "")
	if c.base != "https://h/sub" {
		t.Fatal(c.base)
	}
	if !isLoopbackHost("app.localhost") || isLoopbackHost("localhost.evil.com") {
		t.Fatal("loopback detection")
	}
}

func TestSameOrigin(t *testing.T) {
	t.Parallel()

	cases := []struct {
		a, b string
		want bool
	}{
		{"https://h", "https://h/x", true}, {"https://H", "https://h", true}, {"https://h", "http://h", false},
		{"https://h:1", "https://h", false}, {"https://h", "", false}, {"", "", false}, {"https://h", "https://h.evil", false},
	}
	for _, c := range cases {
		if got := sameOrigin(c.a, c.b); got != c.want {
			t.Errorf("%q %q: %v", c.a, c.b, got)
		}
	}
}

func TestMiscHelpers(t *testing.T) {
	t.Parallel()

	if mimeType("a.pdf") != "application/pdf" || mimeType("a.unknownext") != "application/octet-stream" || strings.Contains(mimeType("a.txt"), ";") {
		t.Fatal("mime")
	}
	if p, err := readPasswordLine(strings.NewReader("pw\r\nrest")); err != nil || p != "pw" {
		t.Fatal(p, err)
	}
	if _, err := readPasswordLine(strings.NewReader("\n")); err == nil {
		t.Fatal("empty password accepted")
	}
	if pick("", "", "c") != "c" || pick() != "" {
		t.Fatal("pick")
	}
	if _, err := parseBool("x", "yes"); err == nil {
		t.Fatal("parseBool")
	}
	if (&apiError{Status: 500}).Error() != "server: Internal Server Error (500)" {
		t.Fatal((&apiError{Status: 500}).Error())
	}
}
