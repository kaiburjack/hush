package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"reflect"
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
func strictScan(data []byte, fields map[string]bool) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	type frame struct {
		obj    bool
		keys   map[string]bool
		expect bool // next string token in an object is a key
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
		// A value finished: an enclosing object expects a key next.
		if len(stack) > 0 && stack[len(stack)-1].obj {
			stack[len(stack)-1].expect = true
		}
	}
}
