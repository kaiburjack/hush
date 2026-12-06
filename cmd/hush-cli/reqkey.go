package main

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/HBTGmbH/hush/internal/hushcrypto"
)

// requestRecord is the requester's private state for a secret request: the
// web app's v2 record (docs/DESIGN.md §1.4, web/src/lib/requestStore.ts).
// The CLI writes it byte for byte like the browser's JSON.stringify(rec), so
// a key file can be pasted into the browser's import and a browser export
// can be used with --key.
type requestRecord struct {
	ID          string
	PrivateKey  string // b64u PKCS#8 P-256
	PQSeed      string // b64u 64-byte ML-KEM-768 seed
	PublicKey   string // b64u requestPublicKey (1250 bytes)
	ManageToken string
	LabelKey    string // b64u 32 bytes: seals the label and note, and gives the reply token and MAC key
	Label       string
	Note        string // omitted when empty
	CreatedAt   string
	ExpiresAt   string
	Collected   bool // omitted when false
	Cancelled   bool // omitted when false

	priv     *hushcrypto.RequestPrivateKey // checked against PublicKey on load
	pub      []byte
	labelKey []byte // LabelKey decoded
}

// marshal encodes the record like the browser's JSON.stringify: the same key
// order, optional keys omitted the same way and JavaScript string escaping.
func (r *requestRecord) marshal() []byte {
	var b strings.Builder
	field := func(name string) {
		if b.Len() > 1 {
			b.WriteByte(',')
		}
		jsQuote(&b, name)
		b.WriteByte(':')
	}
	str := func(name, v string) {
		field(name)
		jsQuote(&b, v)
	}
	b.WriteByte('{')
	field("v")
	b.WriteByte('2')
	str("id", r.ID)
	str("privateKey", r.PrivateKey)
	str("pqSeed", r.PQSeed)
	str("publicKey", r.PublicKey)
	str("manageToken", r.ManageToken)
	str("labelKey", r.LabelKey)
	str("label", r.Label)
	if r.Note != "" {
		str("note", r.Note)
	}
	str("createdAt", r.CreatedAt)
	str("expiresAt", r.ExpiresAt)
	if r.Collected {
		field("collected")
		b.WriteString("true")
	}
	if r.Cancelled {
		field("cancelled")
		b.WriteString("true")
	}
	b.WriteByte('}')
	return []byte(b.String())
}

// jsQuote writes s as JSON.stringify does: only '"', '\\' and control
// characters are escaped (short forms where JavaScript has them, else
// lowercase \u00xx); everything else, U+2028/U+2029 included, is literal.
func jsQuote(b *strings.Builder, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				outf(b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
}

// maxKeyFileBytes bounds a key file (a record is a few KiB; a browser keeps
// labels up to 500 and notes up to 10000 characters).
const maxKeyFileBytes = 256 << 10

// parseRequestRecord validates a key file like the browser's import
// (parseStoredRequest, then the check that both private parts rebuild the
// public key). Errors name the problem but never echo key material.
func parseRequestRecord(raw []byte) (*requestRecord, error) {
	// Exact, unique names and valid UTF-8 (strictObject); trimmed like the
	// browser's import (trimAscii: no vertical tab).
	top, jerr := strictObject(bytes.Trim(raw, " \t\n\f\r"))
	if jerr != nil {
		return nil, errors.New("it is not a Hush request key (expected the JSON a browser exports on /request)")
	}
	var v float64
	if m, ok := top["v"]; !ok || json.Unmarshal(m, &v) != nil {
		return nil, errors.New("it is not a Hush request key (no version)")
	}
	switch v {
	case 2:
	case 1:
		return nil, errors.New("it is an old (v1, P-256-only) request key, which can no longer be used; create a new request")
	default:
		return nil, fmt.Errorf("unsupported request key version %v", v)
	}
	r := &requestRecord{}
	str := func(name string, dst *string, required bool) error {
		m, ok := top[name]
		if !ok {
			if required {
				return fmt.Errorf("the field %q is missing", name)
			}
			return nil
		}
		if len(m) == 0 || m[0] != '"' || json.Unmarshal(m, dst) != nil {
			return fmt.Errorf("the field %q is not a string", name)
		}
		return nil
	}
	boolean := func(name string, dst *bool) error {
		if _, present := top[name]; !present {
			return nil
		}
		var ok bool
		if *dst, ok = jsonBool(top, name); !ok { // null too, as in the browser
			return fmt.Errorf("the field %q is not true or false", name)
		}
		return nil
	}
	for _, f := range []struct {
		name string
		dst  *string
		req  bool
	}{
		{"id", &r.ID, true}, {"privateKey", &r.PrivateKey, true}, {"pqSeed", &r.PQSeed, true},
		{"publicKey", &r.PublicKey, true}, {"manageToken", &r.ManageToken, true}, {"label", &r.Label, true},
		{"note", &r.Note, false}, {"createdAt", &r.CreatedAt, true}, {"expiresAt", &r.ExpiresAt, true},
	} {
		if err := str(f.name, f.dst, f.req); err != nil {
			return nil, err
		}
	}
	if err := boolean("collected", &r.Collected); err != nil {
		return nil, err
	}
	if err := boolean("cancelled", &r.Cancelled); err != nil {
		return nil, err
	}
	// Every request has a label key: it seals the label and note, and the
	// reply token and the reply MAC key come from it (DESIGN §1.4).
	switch m, ok := top["labelKey"]; {
	case !ok:
		return nil, errors.New(`the field "labelKey" is missing`)
	case string(m) == "null":
		return nil, errors.New(`it has no label key ("labelKey": null), so its link can't be answered and its reply can't be verified; create a new request`)
	default:
		var lk string
		if json.Unmarshal(m, &lk) != nil {
			return nil, errors.New(`the field "labelKey" is not a string`)
		}
		b, err := hushcrypto.DecodeB64Strict(lk)
		if err != nil || len(b) != hushcrypto.LinkKeySize {
			return nil, errors.New(`the field "labelKey" is not a valid key`)
		}
		r.LabelKey, r.labelKey = lk, b
	}
	if !secretIDRe.MatchString(r.ID) {
		return nil, errors.New(`the field "id" is not a valid request ID`)
	}
	if len(r.ManageToken) < 16 || !printableASCII(r.ManageToken) {
		return nil, errors.New(`the field "manageToken" is not a valid token`)
	}
	for _, d := range []struct{ name, v string }{{"createdAt", r.CreatedAt}, {"expiresAt", r.ExpiresAt}} {
		if _, err := parseTime(d.v); err != nil {
			return nil, fmt.Errorf("the field %q is not a date", d.name)
		}
	}
	pkcs8, err1 := hushcrypto.DecodeB64Strict(r.PrivateKey)
	seed, err2 := hushcrypto.DecodeB64Strict(r.PQSeed)
	pub, err3 := hushcrypto.DecodeB64Strict(r.PublicKey)
	if err1 != nil || err2 != nil || err3 != nil || len(seed) != hushcrypto.PQSeedSize {
		return nil, errors.New("the keys in it are damaged")
	}
	if _, err := hushcrypto.ParseRequestPublicKey(pub); err != nil {
		return nil, errors.New("its public key is not a hybrid P-256 + ML-KEM-768 request key")
	}
	priv, err := hushcrypto.NewRequestPrivateKey(pkcs8, seed)
	if err != nil {
		return nil, errors.New("its private keys are damaged")
	}
	// Both private parts must rebuild the stored public key (as on import in
	// the browser): a swapped half would make every reply unreadable.
	if subtle.ConstantTimeCompare(priv.PublicKey(), pub) != 1 {
		return nil, errors.New("its private keys do not match its public key")
	}
	r.priv, r.pub = priv, pub
	return r, nil
}

func printableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// parseTime accepts the timestamps browsers (toISOString) and the server
// (RFC 3339) write.
func parseTime(s string) (time.Time, error) {
	if len(s) > 64 {
		return time.Time{}, errors.New("too long")
	}
	return time.Parse(time.RFC3339Nano, s)
}

// isoMillis formats like JavaScript's Date.prototype.toISOString.
func isoMillis(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

// loadKeyFile reads and checks a request key file (CLI- or browser-written).
func loadKeyFile(path string, e env) (*requestRecord, error) {
	if path == "" {
		return nil, usageErr("--key FILE is required (the request key written by \"request create --key-out\" or exported in the browser)")
	}
	f, err := os.Open(path) //nolint:gosec // G304: the user names their own key file
	if err != nil {
		return nil, usageErr("request key %s: %v", termSafe(path, false), unwrapPathError(err))
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return nil, usageErr("request key %s is not a regular file", termSafe(path, false))
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxKeyFileBytes+1))
	if err != nil {
		return nil, usageErr("request key %s: %v", termSafe(path, false), err)
	}
	if len(raw) > maxKeyFileBytes {
		return nil, usageErr("request key %s is too large to be a request key", termSafe(path, false))
	}
	rec, err := parseRequestRecord(raw)
	if err != nil {
		return nil, usageErr("request key %s: %v", termSafe(path, false), err)
	}
	if st.Mode().Perm()&0o077 != 0 {
		outf(e.stderr, "hush-cli: warning: %s holds a private request key but is readable by other users (chmod 600 it)\n", termSafe(path, false))
	}
	return rec, nil
}

// writeKeyFileAtomic replaces path with data: a private temp file in the same
// directory, synced, then renamed over it. Readers see the old or the new
// record, never a mix.
func writeKeyFileAtomic(path string, data []byte, fs *fileOps) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".hush-request-*.tmp") // 0600, O_EXCL
	if err != nil {
		return err
	}
	name := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(name)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := fs.orReal().rename(name, path); err != nil {
		return err
	}
	ok = true
	if d, err := os.Open(dir); err == nil { //nolint:gosec // G304: the key file's own directory
		_ = d.Sync() // make the rename durable where the OS supports it
		_ = d.Close()
	}
	return nil
}

// markRecord updates a flag in the key file after a completed action, as the
// browser does (collected, cancelled). Best effort: the server is the source
// of truth, so a failure is only reported.
func markRecord(path string, rec *requestRecord, set func(*requestRecord), e env) {
	before := rec.marshal()
	set(rec)
	after := rec.marshal()
	if bytes.Equal(before, after) {
		return
	}
	if err := writeKeyFileAtomic(path, after, e.files); err != nil {
		outf(e.stderr, "hush-cli: note: could not update %s: %v\n", termSafe(path, false), unwrapPathError(err))
	}
}

// labelText checks a label or note like the web form: UTF-8, no control
// characters other than tab and newline, and at most max code points after
// trimming.
func labelText(what, s string, max int) (string, error) {
	if !utf8.ValidString(s) {
		return "", usageErr("request create: the %s is not UTF-8 text", what)
	}
	s = strings.TrimSpace(s)
	for _, r := range s {
		if r != '\t' && r != '\n' && (r < 0x20 || (r >= 0x7f && r < 0xa0)) {
			return "", usageErr("request create: the %s contains control characters (%s); only tabs and newlines are allowed", what, strconv.QuoteRune(r))
		}
	}
	if n := utf8.RuneCountInString(s); n > max {
		return "", usageErr("request create: the %s has %d characters; this server allows at most %d", what, n, max)
	}
	return s, nil
}
