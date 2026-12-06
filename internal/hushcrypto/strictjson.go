package hushcrypto

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

// Strict JSON (docs/DESIGN.md §1.2, "Reading decrypted JSON"): every JSON
// document a client decrypts or imports (secret payloads, file metadata,
// request label and note tags, request key files) is read the same way by
// the CLI and the web app (web/src/crypto/strictjson.ts), so both accept
// exactly the same inputs:
//
//   - valid UTF-8 (the web decodes with a fatal TextDecoder that keeps a
//     byte order mark, which JSON then refuses);
//   - exactly one JSON value (RFC 8259), nothing after it;
//   - at most MaxJSONDepth nested arrays and objects;
//   - no object, at any depth, with two member names that are equal after
//     FoldName (exact duplicates, and ones differing only in case: two
//     parsers could pick different ones, and Go's struct decoding matches
//     names case-insensitively).
//
// Members are then read by their exact names. testdata/strict-json.json
// holds the cases both implementations are tested against.

// MaxJSONDepth bounds the nesting of decrypted JSON (no client writes any).
const MaxJSONDepth = 64

var errNotStrict = errors.New("not strict JSON")

// FoldName is the case folding for duplicate member names: every code point
// mapped by Unicode's simple lowercase mapping (unicode.ToLower), and
// invalid UTF-16 escapes already decoded as U+FFFD (as encoding/json does).
func FoldName(s string) string { return strings.ToLower(s) }

// CheckStrictJSON reports whether data is one strict JSON value (see above).
func CheckStrictJSON(data []byte) error {
	if !utf8.Valid(data) {
		return fmt.Errorf("%w: invalid UTF-8", errNotStrict)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber() // any number syntax is accepted, as by JSON.parse (1e400 is Infinity there)
	type frame struct {
		names   map[string]bool // nil for arrays
		wantKey bool
	}
	var stack []frame
	afterValue := func() {
		if n := len(stack); n > 0 && stack[n-1].names != nil {
			stack[n-1].wantKey = true
		}
	}
	started := false
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) && started && len(stack) == 0 {
			return nil
		}
		if err != nil {
			return errNotStrict
		}
		if started && len(stack) == 0 {
			return fmt.Errorf("%w: data after the value", errNotStrict)
		}
		started = true
		switch v := tok.(type) {
		case json.Delim:
			switch v {
			case '{', '[':
				if len(stack) >= MaxJSONDepth {
					return fmt.Errorf("%w: nested too deeply", errNotStrict)
				}
				f := frame{}
				if v == '{' {
					f = frame{names: map[string]bool{}, wantKey: true}
				}
				stack = append(stack, f)
			default:
				stack = stack[:len(stack)-1]
				afterValue()
			}
		case string:
			if n := len(stack); n > 0 && stack[n-1].names != nil && stack[n-1].wantKey {
				f := FoldName(v)
				if stack[n-1].names[f] {
					return fmt.Errorf("%w: the name %q appears twice (or in another case)", errNotStrict, v)
				}
				stack[n-1].names[f] = true
				stack[n-1].wantKey = false
				continue
			}
			afterValue()
		default:
			afterValue()
		}
	}
}

// StrictObject parses data as one strict JSON object and returns its
// members by exact name.
func StrictObject(data []byte) (map[string]json.RawMessage, error) {
	if err := CheckStrictJSON(data); err != nil {
		return nil, err
	}
	if t := bytes.TrimLeft(data, " \t\r\n"); len(t) == 0 || t[0] != '{' {
		return nil, fmt.Errorf("%w: not an object", errNotStrict)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, errNotStrict
	}
	return m, nil
}
