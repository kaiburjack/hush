package auth

import (
	"encoding/json"
	"testing"

	"github.com/HBTGmbH/hush/internal/config"
)

func TestAllowedIsASCIIOnly(t *testing.T) {
	t.Parallel()

	a := &Auth{cfg: config.Auth{AllowedDomains: []string{"acme-sso.com"}, AllowedEmails: []string{"kim@partner.org"}}}
	for _, c := range []struct {
		email string
		want  bool
	}{
		{"u@acme-sso.com", true},
		{"U@ACME-SSO.COM", true},
		{" u@acme-sso.com ", true},
		{"u@acme-ſso.com", false}, // long s folds to "s" under Unicode rules
		{"kim@partner.org", true},
		{"Kim@partner.org", false}, // Kelvin sign folds to "k"
		{"u@sub.acme-sso.com", false},
		{"u@acme-sso.com.evil", false},
		{"@acme-sso.com", false},
	} {
		if got := a.Allowed(c.email); got != c.want {
			t.Errorf("Allowed(%q) = %v, want %v", c.email, got, c.want)
		}
	}
}

func TestVerifiedEmailClaim(t *testing.T) {
	t.Parallel()

	a := &Auth{cfg: config.Auth{VerifiedEmailClaim: "xms_edov"}}
	raw := func(v string) map[string]json.RawMessage {
		return map[string]json.RawMessage{"xms_edov": json.RawMessage(v)}
	}
	c := idClaims{Email: "Ann@Corp.com"}
	// Same rule as email_verified: JSON true or "true" in any case, nothing else.
	for v, want := range map[string]bool{
		`true`: true, `"true"`: true, `"TRUE"`: true, `"True"`: true,
		`false`: false, `"false"`: false, `"0"`: false, `"1"`: false, `1`: false, `null`: false,
		`"yes"`: false, `" true"`: false, `"ann@corp.com"`: false, `["x@y.z","ann@corp.com"]`: false,
		`["true"]`: false, `{"v":true}`: false,
	} {
		if got := a.emailVerified(c, raw(v)); got != want {
			t.Errorf("%s -> %v, want %v", v, got, want)
		}
	}
	if a.emailVerified(c, map[string]json.RawMessage{}) {
		t.Error("missing claim counted as verified")
	}
	tr := flexBool(true)
	if !(&Auth{}).emailVerified(idClaims{Email: "a@b.c", EmailVerified: &tr}, nil) {
		t.Error("email_verified=true rejected")
	}
}

// L9: the provider-specific claim is consulted only when email_verified is
// absent; an explicit false wins.
func TestVerifiedEmailClaimOnlyWhenEmailVerifiedAbsent(t *testing.T) {
	t.Parallel()

	a := &Auth{cfg: config.Auth{VerifiedEmailClaim: "xms_edov"}}
	for tok, want := range map[string]bool{
		`{"email":"eve@corp.example","email_verified":false,"xms_edov":true}`:   false,
		`{"email":"eve@corp.example","email_verified":"false","xms_edov":true}`: false,
		`{"email":"eve@corp.example","xms_edov":true}`:                          true,
		`{"email":"eve@corp.example","email_verified":null,"xms_edov":true}`:    true,
		`{"email":"eve@corp.example","email_verified":true}`:                    true,
	} {
		var c idClaims
		var raw map[string]json.RawMessage
		if err := json.Unmarshal([]byte(tok), &c); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(tok), &raw); err != nil {
			t.Fatal(err)
		}
		if got := a.emailVerified(c, raw); got != want {
			t.Errorf("%s -> %v, want %v", tok, got, want)
		}
	}
}

// L9: email_verified may be a bool or the strings "true"/"false".
func TestEmailVerifiedLenientDecode(t *testing.T) {
	t.Parallel()

	for tok, want := range map[string]bool{
		`{"email":"a@b.c","email_verified":"true"}`:  true,
		`{"email":"a@b.c","email_verified":"TRUE"}`:  true,
		`{"email":"a@b.c","email_verified":"false"}`: false,
		`{"email":"a@b.c","email_verified":true}`:    true,
		`{"email":"a@b.c","email_verified":false}`:   false,
		`{"email":"a@b.c","email_verified":"yes"}`:   false,
		`{"email":"a@b.c","email_verified":1}`:       false,
	} {
		var c idClaims
		if err := json.Unmarshal([]byte(tok), &c); err != nil {
			t.Fatalf("%s: %v", tok, err)
		}
		if got := (&Auth{}).emailVerified(c, nil); got != want {
			t.Errorf("%s -> %v, want %v", tok, got, want)
		}
	}
}
