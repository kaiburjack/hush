// Package emailaddr holds the single email-address rule used everywhere in
// hush: OIDC logins, allow-lists and restricted recipients (the web UI
// mirrors it).
//
// The accepted syntax is deliberately narrower than RFC 5321/5322:
//
//   - exactly one '@', at most 254 bytes in total;
//   - the local part is a dot-atom of at most 64 bytes: RFC 5322 atext
//     (A-Z a-z 0-9 and !#$%&'*+/=?^_`{|}~-) with single dots only between
//     atoms; no quoted strings or comments;
//   - the domain is one or more LDH labels (A-Z a-z 0-9 and '-', 1-63
//     bytes, not starting or ending with '-') separated by single dots; no
//     address literals, no trailing dot;
//   - ASCII only. Internationalised domains must be entered in their
//     punycode ("xn--") form and non-ASCII local parts are not supported, so
//     control, bidi and look-alike characters can never reach an address.
package emailaddr

import "strings"

const (
	maxAddress = 254
	maxLocal   = 64
	maxLabel   = 63
)

// Valid reports whether s is an acceptable address (see the package doc).
// It does not trim: pass the result of Normalize to accept surrounding space.
func Valid(s string) bool {
	if len(s) > maxAddress {
		return false
	}
	local, domain, ok := strings.Cut(s, "@")
	if !ok || strings.IndexByte(domain, '@') >= 0 {
		return false
	}
	return len(local) <= maxLocal && validDotAtom(local) && validDomain(domain)
}

// Normalize trims surrounding white space and lowercases ASCII letters in
// the whole address. Non-ASCII is left alone (no Unicode case folding: "ſ"
// must never turn into "s").
func Normalize(s string) string {
	b := []byte(strings.TrimSpace(s))
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

func validDotAtom(s string) bool {
	if s == "" {
		return false
	}
	for atom := range strings.SplitSeq(s, ".") {
		if atom == "" {
			return false
		}
		for i := 0; i < len(atom); i++ {
			if !isAtext(atom[i]) {
				return false
			}
		}
	}
	return true
}

func validDomain(s string) bool {
	if s == "" {
		return false
	}
	for label := range strings.SplitSeq(s, ".") {
		if label == "" || len(label) > maxLabel || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			if c := label[i]; !isAlnum(c) && c != '-' {
				return false
			}
		}
	}
	return true
}

func isAlnum(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9'
}

func isAtext(c byte) bool {
	return isAlnum(c) || strings.IndexByte("!#$%&'*+/=?^_`{|}~-", c) >= 0
}
