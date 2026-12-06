package hushcrypto

import (
	"encoding/json"
	"errors"
	"os"
	"testing"
)

// strictJSONCases is testdata/strict-json.json, which the web's
// src/crypto/strictjson.test.ts checks too: both clients accept exactly the
// same decrypted JSON.
type strictJSONCase struct {
	Name    string `json:"name"`
	B64U    string `json:"b64u"`
	Strict  bool   `json:"strict"`
	Object  bool   `json:"object"`
	Payload string `json:"payload"`
}

func loadStrictJSONCases(t *testing.T) []strictJSONCase {
	t.Helper()
	raw, err := os.ReadFile("../../testdata/strict-json.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Cases []strictJSONCase `json:"cases"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Cases) < 20 {
		t.Fatalf("only %d cases", len(f.Cases))
	}
	return f.Cases
}

func TestStrictJSONSharedCases(t *testing.T) {
	t.Parallel()

	for _, c := range loadStrictJSONCases(t) {
		data, err := B64.DecodeString(c.B64U)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if got := CheckStrictJSON(data) == nil; got != c.Strict {
			t.Errorf("%s: strict = %v, want %v", c.Name, got, c.Strict)
		}
		if _, oerr := StrictObject(data); (oerr == nil) != c.Object {
			t.Errorf("%s: object = %v, want %v", c.Name, oerr == nil, c.Object)
		}
		p, err := ParsePayload(data)
		got := "reject"
		switch p.(type) {
		case *TextPayload:
			got = "text"
		case *FilePayload:
			got = "file"
		}
		if got != c.Payload {
			t.Errorf("%s: payload = %s (%v), want %s", c.Name, got, err, c.Payload)
		}
		if got == "reject" && !errors.Is(err, ErrMalformed) && !errors.Is(err, ErrUnsupportedVersion) {
			t.Errorf("%s: payload error %v", c.Name, err)
		}
	}
}

func TestFoldNameMatchesSimpleLowercase(t *testing.T) {
	t.Parallel()

	for in, want := range map[string]string{"Text": "text", "K": "k", "İ": "i", "Σ": "σ", "ß": "ß", "�": "�"} {
		if got := FoldName(in); got != want {
			t.Errorf("FoldName(%q) = %q, want %q", in, got, want)
		}
	}
}
