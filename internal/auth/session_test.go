package auth

import (
	"strings"
	"testing"
	"time"
)

type payload struct {
	A string `json:"a"`
	N int    `json:"n"`
}

func TestSignerRoundTrip(t *testing.T) {
	t.Parallel()

	s := signer{key: []byte("0123456789abcdef0123456789abcdef")}
	tok, err := s.seal("session", payload{A: "x", N: 7}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	var got payload
	if err := s.open("session", tok, &got); err != nil || got != (payload{A: "x", N: 7}) {
		t.Fatalf("open: %+v %v", got, err)
	}
}

func TestSignerRejects(t *testing.T) {
	t.Parallel()

	s := signer{key: []byte("0123456789abcdef0123456789abcdef")}
	tok, _ := s.seal("session", payload{A: "x"}, time.Minute)
	p, sig, _ := strings.Cut(tok, ".")
	flip := func(str string, i int) string {
		b := []byte(str)
		if b[i] == 'A' {
			b[i] = 'B'
		} else {
			b[i] = 'A'
		}
		return string(b)
	}
	expired, _ := s.seal("session", payload{A: "x"}, -time.Second)
	forged, _ := signer{key: []byte("another-key-another-key-another!")}.seal("session", payload{A: "x"}, time.Minute)
	notJSON := b64.EncodeToString([]byte("not json")) + "." + b64.EncodeToString(s.mac("session", []byte("not json")))
	badInner := func() string {
		raw := []byte(`{"exp":9999999999,"v":"a string, not an object"}`)
		return b64.EncodeToString(raw) + "." + b64.EncodeToString(s.mac("session", raw))
	}()
	cases := map[string]struct{ purpose, tok string }{
		"wrong purpose":     {"login", tok},
		"tampered payload":  {"session", flip(p, 3) + "." + sig},
		"tampered mac":      {"session", p + "." + flip(sig, 3)},
		"truncated mac":     {"session", p + "." + sig[:10]},
		"no dot":            {"session", p + sig},
		"empty":             {"session", ""},
		"bad base64":        {"session", "!!!." + sig},
		"bad base64 mac":    {"session", p + ".!!!"},
		"expired":           {"session", expired},
		"other key":         {"session", forged},
		"valid mac no json": {"session", notJSON},
		"wrong inner type":  {"session", badInner},
	}
	for name, c := range cases {
		var got payload
		if err := s.open(c.purpose, c.tok, &got); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := s.seal("x", make(chan int), time.Minute); err == nil {
		t.Error("unmarshalable value sealed")
	}
}
