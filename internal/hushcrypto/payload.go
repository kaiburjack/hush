package hushcrypto

import (
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"
)

// TextPayload is {"v":1,"type":"text","text":...}.
type TextPayload struct {
	Text string
	// ReplyMAC is a request reply's "replyMac" (b64u; §1.4 "Reply
	// authorisation"), written last; omitted when empty.
	ReplyMAC string
}

// FilePayload is the envelope payload of a file secret (§1.2).
type FilePayload struct {
	Name      string
	Mime      string
	Size      int64 // plaintext bytes
	ChunkSize int
	Nonce     string // b64u, 8 bytes
	Note      string // "text"; omitted when empty
	ReplyMAC  string // "replyMac" of a request reply, written last; omitted when empty
}

// Marshal encodes a text payload exactly like the browser's JSON.stringify.
func (p TextPayload) Marshal() ([]byte, error) {
	if !utf8.ValidString(p.Text) || !utf8.ValidString(p.ReplyMAC) {
		return nil, fmt.Errorf("text is not valid UTF-8")
	}
	var b strings.Builder
	b.WriteString(`{"v":1,"type":"text","text":`)
	jsString(&b, p.Text)
	writeReplyMAC(&b, p.ReplyMAC)
	b.WriteByte('}')
	return []byte(b.String()), nil
}

// Marshal encodes a file payload exactly like the browser's JSON.stringify,
// with keys in the browser's order.
func (p FilePayload) Marshal() ([]byte, error) {
	for _, s := range []string{p.Name, p.Mime, p.Nonce, p.Note, p.ReplyMAC} {
		if !utf8.ValidString(s) {
			return nil, fmt.Errorf("file metadata is not valid UTF-8")
		}
	}
	if p.Size < 0 || p.Size > 1<<53-1 || p.ChunkSize <= 0 || p.ChunkSize > MaxChunkSize {
		return nil, fmt.Errorf("invalid file size or chunk size")
	}
	var b strings.Builder
	b.WriteString(`{"v":1,"type":"file","name":`)
	jsString(&b, p.Name)
	b.WriteString(`,"mime":`)
	jsString(&b, p.Mime)
	b.WriteString(`,"size":`)
	b.WriteString(strconv.FormatInt(p.Size, 10))
	b.WriteString(`,"chunkSize":`)
	b.WriteString(strconv.Itoa(p.ChunkSize))
	b.WriteString(`,"nonce":`)
	jsString(&b, p.Nonce)
	if p.Note != "" {
		b.WriteString(`,"text":`)
		jsString(&b, p.Note)
	}
	writeReplyMAC(&b, p.ReplyMAC)
	b.WriteByte('}')
	return []byte(b.String()), nil
}

func writeReplyMAC(b *strings.Builder, mac string) {
	if mac != "" {
		b.WriteString(`,"replyMac":`)
		jsString(b, mac)
	}
}

// jsString writes s as JSON.stringify does: only '"', '\\' and control
// characters are escaped (lowercase \u00xx), everything else is literal UTF-8.
func jsString(b *strings.Builder, s string) {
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
				fmt.Fprintf(b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
}

// ParsePayload validates decrypted payload JSON like the browser does and
// returns *TextPayload or *FilePayload. The JSON must pass StrictObject
// (valid UTF-8, unique names at every level, also across case), exactly as
// in the web app (parseStrictJSON); members are read by exact name.
func ParsePayload(plain []byte) (any, error) {
	raw, err := StrictObject(plain)
	if err != nil {
		return nil, fmt.Errorf("%w: payload: %w", ErrMalformed, err)
	}
	var v float64
	if m, ok := raw["v"]; !ok || json.Unmarshal(m, &v) != nil || v != 1 {
		return nil, fmt.Errorf("%w: payload", ErrUnsupportedVersion)
	}
	str := func(k string) (string, bool) {
		m, ok := raw[k]
		if !ok || len(m) == 0 || m[0] != '"' {
			return "", false
		}
		var s string
		if json.Unmarshal(m, &s) != nil {
			return "", false
		}
		return s, true
	}
	num := func(k string) (float64, bool) {
		m, ok := raw[k]
		if !ok {
			return 0, false
		}
		var n float64
		if json.Unmarshal(m, &n) != nil {
			return 0, false
		}
		return n, true
	}
	// A reply's MAC is read only when it is a string; anything else is
	// ignored here (as in the browser) and fails the reply's verification.
	mac, _ := str("replyMac")
	typ, _ := str("type")
	switch typ {
	case "text":
		if t, ok := str("text"); ok {
			return &TextPayload{Text: t, ReplyMAC: mac}, nil
		}
	case "file":
		name, ok1 := str("name")
		mime, ok2 := str("mime")
		nonce, ok3 := str("nonce")
		size, ok4 := num("size")
		chunk, ok5 := num("chunkSize")
		note, hasNote := str("text")
		if _, present := raw["text"]; present && !hasNote {
			break
		}
		if ok1 && ok2 && ok3 && ok4 && ok5 && isSafeInt(size) && size >= 0 && isSafeInt(chunk) && chunk > 0 && chunk <= MaxChunkSize {
			return &FilePayload{Name: name, Mime: mime, Nonce: nonce, Size: int64(size), ChunkSize: int(chunk), Note: note, ReplyMAC: mac}, nil
		}
	}
	return nil, fmt.Errorf("%w: payload has an unexpected shape", ErrMalformed)
}

func isSafeInt(f float64) bool {
	return f == math.Trunc(f) && math.Abs(f) <= 1<<53-1
}
