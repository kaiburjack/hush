package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/HBTGmbH/hush/internal/events"
)

// legacyDecode is the request decoding that strictScan, strictUnmarshal and
// readBody replaced (encoding/json's Decoder for the scan and the decode):
// the reference the in-place versions must agree with.
func legacyDecode(data []byte, dst any) error {
	if err := legacyStrictScan(data, jsonFieldNames(dst)); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errTrailing
	}
	return nil
}

func legacyStrictScan(data []byte, fields map[string]bool) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	type frame struct {
		obj    bool
		keys   map[string]bool
		expect bool
	}
	var stack []*frame
	top := true
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			if len(stack) != 0 {
				return io.ErrUnexpectedEOF
			}
			return nil
		}
		if err != nil {
			return err
		}
		if len(stack) == 0 && !top {
			return errTrailing
		}
		var cur *frame
		if len(stack) > 0 {
			cur = stack[len(stack)-1]
		}
		if cur != nil && cur.obj && cur.expect {
			if d, ok := tok.(json.Delim); ok && d == '}' {
				stack = stack[:len(stack)-1]
				top = false
				if len(stack) > 0 && stack[len(stack)-1].obj {
					stack[len(stack)-1].expect = true
				}
				continue
			}
			key, _ := tok.(string)
			folded := strings.ToLower(key)
			if cur.keys[folded] {
				return errors.New("duplicate field " + strconv.Quote(events.Clip(key, 64)))
			}
			cur.keys[folded] = true
			if len(stack) == 1 && fields != nil && !fields[key] {
				return errors.New("json: unknown field " + strconv.Quote(key))
			}
			cur.expect = false
			continue
		}
		top = false
		switch tok {
		case json.Delim('{'):
			stack = append(stack, &frame{obj: true, keys: map[string]bool{}, expect: true})
			continue
		case json.Delim('['):
			stack = append(stack, &frame{})
			continue
		case json.Delim('}'), json.Delim(']'):
			stack = stack[:len(stack)-1]
		}
		if len(stack) > 0 && stack[len(stack)-1].obj {
			stack[len(stack)-1].expect = true
		}
	}
}

// newDecode is decodeJSON's decoding without the HTTP plumbing.
func newDecode(data []byte, dst any) error {
	if err := strictScan(data, jsonFieldNames(dst)); err != nil {
		return err
	}
	return strictUnmarshal(data, dst)
}

// checkDecodeAgreement decodes body into every request type both ways: the
// same acceptance, the same client message and the same value.
func checkDecodeAgreement(t *testing.T, body []byte) {
	t.Helper()
	for _, typ := range []reflect.Type{
		reflect.TypeFor[createSecretReq](), reflect.TypeFor[createRequestReq](),
		reflect.TypeFor[respondReq](), reflect.TypeFor[codeReq](),
	} {
		got, want := reflect.New(typ), reflect.New(typ)
		gerr, werr := newDecode(body, got.Interface()), legacyDecode(body, want.Interface())
		if (gerr == nil) != (werr == nil) {
			t.Fatalf("%s %q: in place %v, reference %v", typ, body, gerr, werr)
		}
		if gerr != nil {
			if g, w := jsonErrorMessage(gerr), jsonErrorMessage(werr); g != w {
				t.Fatalf("%s %q: message %q, reference %q", typ, body, g, w)
			}
			continue
		}
		if !reflect.DeepEqual(got.Interface(), want.Interface()) {
			t.Fatalf("%s %q: decoded %+v, reference %+v", typ, body, got.Interface(), want.Interface())
		}
	}
}

var decodeCorpus = []string{
	``, ` `, `null`, `{}`, `[]`, `"x"`, `1`, `{} `, "{}\n\t", `{}{}`, `{} {}`, `{} x`, `{} ,`, `{},`, `{}:`, `{} ]`,
	`{`, `{"a"`, `{"a":`, `{"a":1`, `{"a":1,`, `{"ciphertext":"AQ"`,
	`{"ciphertext":"AQ","expiresIn":3600,"oneTime":true}`,
	`{"ciphertext":"AQ","expiresIn":3600,"oneTime":true,"oneTime":false}`,
	`{"ciphertext":"AQ","ONETIME":false}`, `{"OneTime":true}`, `{"oneTime":"true"}`, `{"expiresIn":1e999}`,
	`{"expiresIn":1.5}`, `{"expiresIn":-1}`, `{"expiresIn":null}`, `{"receipt":null}`, `{"receipt":true}`,
	`{"fileSize":9223372036854775808}`, `{"ciphertext":"é\ud800"}`, "{\"ciphertext\":\"\xff\xfe\"}",
	"{\"ciphertext\":\"a\x00\"}", `{"ciphertext":"a\nb"}`, `{"ciphertext":1}`, `{"ciphertext":{"a":1,"A":2}}`,
	`{"ciphertext":[{"a":1},{"a":2}]}`, `{"x":1}`, `{"ciphertext":"x","x":1}`, `{"ciphertexT":"x"}`,
	`{"label":"","publicKey":"","expiresIn":3600,"responseExpiresIn":3600}`,
	`{"email":"a@b.c","code":"123456"}`, `{"code":"1","code":"2"}`, `{"code":"1"}`, `{"code":"1","code":"2"}`,
	`  {"oneTime":true}  `, `{"oneTime":true}` + "\x00", `{"oneTime":tru}`, `{"oneTime":true]`, `[{"oneTime":true}]`,
	`{"hasFile":true,"fileSize":"1"}`, `{"notifyLabel":"` + strings.Repeat("a", 5000) + `"}`,
}

func TestStrictDecodeMatchesReference(t *testing.T) {
	t.Parallel()
	for _, s := range decodeCorpus {
		checkDecodeAgreement(t, []byte(s))
	}
	big := []byte(`{"ciphertext":"` + envelope(false, 256<<10) + `","expiresIn":3600,"oneTime":true}`)
	checkDecodeAgreement(t, big)
}

func FuzzStrictDecode(f *testing.F) {
	for _, s := range decodeCorpus {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		checkDecodeAgreement(t, body)
	})
}

// readBody returns the body whatever the declared length (net/http enforces
// Content-Length, but a short or long body must not lose or invent bytes).
func TestReadBody(t *testing.T) {
	t.Parallel()
	for _, n := range []int{0, 1, 511, 512, 4096, bodyPrealloc - 1, bodyPrealloc, bodyPrealloc + 1, 3*bodyPrealloc + 7} {
		body := bytes.Repeat([]byte("x"), n)
		for _, declared := range []int64{-1, 0, 1, int64(n) - 1, int64(n), int64(n) + 1, 10 * int64(n)} {
			got, err := readBody(io.MultiReader(bytes.NewReader(body[:n/2]), bytes.NewReader(body[n/2:])), declared)
			if err != nil || !bytes.Equal(got, body) {
				t.Fatalf("n=%d declared=%d: %d bytes, %v", n, declared, len(got), err)
			}
		}
	}
	want := errors.New("boom")
	if _, err := readBody(io.MultiReader(bytes.NewReader([]byte("abc")), iotest.ErrReader(want)), 10); !errors.Is(err, want) {
		t.Fatalf("read error: %v", err)
	}
}
