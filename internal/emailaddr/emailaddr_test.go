package emailaddr

import (
	"strings"
	"testing"
)

func TestValid(t *testing.T) {
	t.Parallel()

	local64 := strings.Repeat("a", 64)
	label63 := strings.Repeat("b", 63)
	// 64 + 1 + 189 = 254 bytes: three 63-byte labels.
	max254 := local64 + "@" + label63 + "." + label63 + "." + strings.Repeat("c", 61)
	for in, want := range map[string]bool{
		// valid
		"a@x":                           true,
		"a@localhost":                   true,
		"first.last+tag@sub.example.co": true,
		"a@xn--bcher-kva.example":       true,
		"A.B@EXAMPLE.COM":               true,
		"o'brien@example.ie":            true,
		"!#$%&'*+/=?^_`{|}~-@x.y":       true,
		"user@a-b.c-d.example":          true,
		"1@2.3":                         true,
		local64 + "@x":                  true,
		"a@" + label63 + ".com":         true,
		max254:                          true,
		// '@' count
		"":          false,
		"a":         false,
		"@x":        false,
		"a@":        false,
		"a@b@c":     false,
		"a@@b":      false,
		"\"a@b\"@c": false,
		// local part dots / characters
		".a@x":   false,
		"a.@x":   false,
		"a..b@x": false,
		".@x":    false,
		"a b@x":  false,
		"a\"b@x": false,
		"a(b)@x": false,
		"a,b@x":  false,
		"a;b@x":  false,
		"a\\b@x": false,
		"a<b>@x": false,
		"[a]@x":  false,
		// domain
		"a@x.":        false,
		"a@.x":        false,
		"a@x..y":      false,
		"a@x/y":       false,
		"a@x?y":       false,
		"a@x#y":       false,
		"a@x:25":      false,
		"a@[1.2.3.4]": false,
		"a@-x.y":      false,
		"a@x-.y":      false,
		"a@x_y.z":     false,
		"a@x y":       false,
		"a@x.y%2f":    false,
		// lengths
		local64 + "a@x":          false,
		"a@" + label63 + "b.com": false,
		max254 + "c":             false,
		local64 + "@" + strings.Repeat("b.", 95) + "cc": false, // 255 bytes
		// whitespace and controls
		" a@x":    false,
		"a@x ":    false,
		"a@x\n":   false,
		"a\x00@x": false,
		"a@x\x7f": false,
		"a\t@x":   false,
		// non-ASCII: IDN must be punycode, no Unicode local parts
		"a@b\u00fccher.example":  false,
		"j\u00fcrgen@example.de": false,
		"a@ex\u0430mple.com":     false, // Cyrillic a (U+0430)
		"a@example.com\u202e":    false, // RLO
		"a\u200e@example.com":    false, // LRM
		"a@ex\u2066ample.com":    false, // LRI
		"a@example\u061c.com":    false, // ALM
		"a@\uff45xample.com":     false, // fullwidth
		"a\u00a0@example.com":    false,
		"a@example.com\xff":      false, // invalid UTF-8
		"u@acme-\u017fso.com":    false,
	} {
		if got := Valid(in); got != want {
			t.Errorf("Valid(%q) = %v, want %v", in, got, want)
		}
	}
	if len(max254) != 254 {
		t.Fatalf("max254 is %d bytes", len(max254))
	}
}

func TestNormalize(t *testing.T) {
	t.Parallel()

	for _, c := range []struct{ in, want string }{
		{" Alice@Example.COM \n", "alice@example.com"},
		{"First.Last+Tag@Sub.Example.Co", "first.last+tag@sub.example.co"},
		{"\u00c4\u00d6@X.de", "\u00c4\u00d6@x.de"},     // ASCII letters only
		{"u@acme-\u017fso.com", "u@acme-\u017fso.com"}, // long s is not folded
		{"\u212aIM@x", "\u212aim@x"},                   // nor is the Kelvin sign
		{"", ""},
	} {
		if got := Normalize(c.in); got != c.want {
			t.Errorf("Normalize(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	if !Valid(Normalize("  A@B.C ")) {
		t.Error("normalised address should be valid")
	}
}

func FuzzValid(f *testing.F) {
	for _, s := range []string{"a@x", "first.last+tag@sub.example.co", ".a@x", "a@x..y", "a@xn--bcher-kva.example"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if !Valid(s) {
			return
		}
		if len(s) > 254 || strings.Count(s, "@") != 1 {
			t.Fatalf("Valid(%q) but bad length or '@' count", s)
		}
		for i := 0; i < len(s); i++ {
			if c := s[i]; c <= ' ' || c >= 0x7f || strings.IndexByte("\"(),:;<>[\\]", c) >= 0 {
				t.Fatalf("Valid(%q) but contains %q", s, c)
			}
		}
		if n := Normalize(s); !Valid(n) {
			t.Fatalf("Normalize(%q) = %q is not valid", s, n)
		}
	})
}
