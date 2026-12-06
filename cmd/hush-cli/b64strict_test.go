package main

import "testing"

// V5: only ASCII whitespace around a whole pasted link is trimmed; the key
// itself follows the strict base64url rule.
func TestParseLinkTrimsOnlyASCIIWhitespace(t *testing.T) {
	t.Parallel()

	const link = "https://hush.example/s/AAAAAAAAAAAAAAAAAAAAAA#key"
	for _, ok := range []string{link, " " + link + "\n", "\t" + link + "\r\n"} {
		if _, err := parseLink(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{" " + link, link + "　", "​" + link} {
		if l, err := parseLink(bad); err == nil && l.key == "key" {
			t.Errorf("%q accepted with Unicode whitespace trimmed", bad)
		}
	}
}
