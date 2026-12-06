package server

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"mime"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/HBTGmbH/hush/internal/events"
)

// V4: request bodies are strict JSON. Go's decoder would accept trailing
// data, duplicate keys (last wins) and case-variant field names; two
// parsers (a proxy, a client library) could then disagree on a value.

var errTrailing = errors.New("trailing data after the JSON value")

// jsonContentType reports whether ct is exactly application/json (an
// optional charset must be utf-8).
func jsonContentType(ct string) bool {
	mt, params, err := mime.ParseMediaType(ct)
	if err != nil || mt != "application/json" {
		return false
	}
	for k, v := range params {
		if k != "charset" || !strings.EqualFold(v, "utf-8") {
			return false
		}
	}
	return true
}

// jsonFieldNames returns the exact JSON names of a struct's fields.
func jsonFieldNames(dst any) map[string]bool {
	t := reflect.TypeOf(dst)
	for t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t == nil || t.Kind() != reflect.Struct {
		return nil
	}
	out := map[string]bool{}
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "-" || !f.IsExported() {
			continue
		}
		if name == "" {
			name = f.Name
		}
		out[name] = true
	}
	return out
}

// strictScan walks the token stream: no duplicate or case-variant keys in
// any object, top-level keys must match dst's field names exactly, and
// nothing may follow the value.
//
// It reads data in place (a bytes.Buffer lets jsontext parse without
// copying) and never materialises string values, only object keys: a large
// ciphertext costs one validating pass and no allocation. The options are
// those of encoding/json's Decoder, which this scan used to run on.
func strictScan(data []byte, fields map[string]bool) error {
	dec := jsontext.NewDecoder(bytes.NewBuffer(data), json.DefaultOptionsV1())
	type frame struct {
		obj    bool
		keys   map[string]bool
		expect bool // next string token in an object is a key
	}
	var stack []*frame
	top := true
	for {
		tok, err := dec.ReadToken()
		if errors.Is(err, io.EOF) {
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
		kind := tok.Kind()
		var cur *frame
		if len(stack) > 0 {
			cur = stack[len(stack)-1]
		}
		if cur != nil && cur.obj && cur.expect {
			if kind == '}' {
				stack = stack[:len(stack)-1]
				top = false
				if len(stack) > 0 && stack[len(stack)-1].obj {
					stack[len(stack)-1].expect = true
				}
				continue
			}
			key := tok.String() // jsontext only yields strings as names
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
		switch kind {
		case '{':
			stack = append(stack, &frame{obj: true, keys: map[string]bool{}, expect: true})
			continue
		case '[':
			stack = append(stack, &frame{})
			continue
		case '}', ']':
			stack = stack[:len(stack)-1]
		default: // a scalar
		}
		// A value finished: an enclosing object expects a key next.
		if len(stack) > 0 && stack[len(stack)-1].obj {
			stack[len(stack)-1].expect = true
		}
	}
}

// strictUnmarshal decodes data (already checked by strictScan: one value,
// nothing after it) into dst as encoding/json's Decoder with
// DisallowUnknownFields does, but in place: the Decoder would first copy
// the value into a buffer of its own, grown in steps.
func strictUnmarshal(data []byte, dst any) error {
	return jsonv2.Unmarshal(data, dst, json.DefaultOptionsV1(), jsonv2.RejectUnknownMembers(true))
}

// bodyPrealloc caps the buffer allocated up front for a declared
// Content-Length: a client that declares a large body and then sends
// nothing pins no more than this.
const bodyPrealloc = 64 << 10

// readBody reads body to its end. A declared length (Content-Length, or
// -1) sizes the buffer so that a large body costs one or two allocations
// and large reads instead of io.ReadAll's many small steps.
func readBody(body io.Reader, declared int64) ([]byte, error) {
	if declared <= 0 {
		return io.ReadAll(body)
	}
	// +1: room for the read that reports EOF.
	buf := make([]byte, 0, min(declared, bodyPrealloc)+1)
	for {
		if len(buf) == cap(buf) {
			want := 2 * cap(buf)
			if int64(cap(buf)) <= declared {
				want = int(min(int64(want), declared+1))
			}
			buf = slices.Grow(buf, want-len(buf))
		}
		n, err := body.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if err == io.EOF {
			return buf, nil
		}
		if err != nil {
			return buf, err
		}
	}
}
